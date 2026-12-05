//go:build linux

// hostrix-agent is the root daemon that executes whitelisted system actions.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/hostrix/hostrix/internal/agent/actions"
	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/helper"
	"github.com/hostrix/hostrix/internal/agent/install"
	"github.com/hostrix/hostrix/internal/agent/jailshell"
	"github.com/hostrix/hostrix/internal/agent/platform"
	"github.com/hostrix/hostrix/internal/agent/server"
	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/autoreply"
	"github.com/hostrix/hostrix/internal/config"
	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/mailspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/selfupdate"
	"github.com/hostrix/hostrix/internal/version"
)

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	var err error
	switch cmd {
	case "serve":
		err = serve(log, args)
	case "install":
		err = installCmd(args)
	case "helper": // tenant-uid file helper; spawned by the agent, never run by hand
		os.Exit(helper.Main())
	case "shell": // sshd ForceCommand for jailed-shell users (runs as the user)
		os.Exit(jailshell.Main())
	case "apply-update": // started by the agent through systemd-run; never run by hand
		err = applyUpdate(args)
	case "php-install": // started by the agent through systemd-run; never run by hand
		err = phpInstallCmd(args)
	case "mail-install": // started by the agent through systemd-run; never run by hand
		err = mailInstallCmd(args)
	case "mail-upgrade": // started by the agent through systemd-run; never run by hand
		err = mailUpgradeCmd(args)
	case "autoreply": // started by Postfix as the reply user, never by hand
		os.Exit(autoreplyCmd(args))
	case "webmail-install": // started by the agent through systemd-run; never run by hand
		err = webmailInstallCmd(args)
	case "firewall-revert": // started by the undo timer; never run by hand
		err = firewallRevertCmd(args)
	case "guard-install": // started by the agent through systemd-run; never run by hand
		err = guardInstallCmd(args)
	case "version":
		fmt.Println(version.String())
	default:
		fmt.Fprintf(os.Stderr, "usage: hostrix-agent [serve|install|version] [flags]\n")
		os.Exit(2)
	}
	if err != nil {
		log.Error("fatal", "err", err)
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func serve(log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/hostrix/hostrix.toml", "path to hostrix.toml")
	_ = fs.Parse(args)
	if os.Geteuid() != 0 {
		return fmt.Errorf("the agent must run as root")
	}
	cfg, err := config.Load(*cfgPath, false)
	if err != nil {
		return err
	}
	key, err := crypto.LoadKey(cfg.Agent.KeyFile)
	if err != nil {
		return fmt.Errorf("agent key: %w", err)
	}
	plat, err := platform.Detect()
	if err != nil {
		return err
	}
	if err := plat.Supported(); err != nil {
		log.Warn("unsupported platform, continuing", "err", err)
	}
	jdir := filepath.Join(cfg.Paths.DataDir, "agent")
	if err := os.MkdirAll(jdir, 0o700); err != nil {
		return err
	}
	allowed := map[uint32]bool{0: true}
	if u, err := user.Lookup("hostrix"); err == nil {
		if id, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
			allowed[uint32(id)] = true
		}
	} else {
		return fmt.Errorf("system user 'hostrix' missing: %w", err)
	}
	env := actions.NewEnv(plat, txn.NewJournal(filepath.Join(jdir, "journal.jsonl")))
	env.Paths.PanelCert, env.Paths.PanelKey = cfg.API.TLSCert, cfg.API.TLSKey
	env.AdminPort, env.UserPort = listenPort(cfg.API.AdminListen, 2087), listenPort(cfg.API.UserListen, 2083)
	srv := &server.Server{Env: env, Registry: actions.Registry(),
		Key: key[:], Socket: cfg.Agent.Socket, SocketGroup: "hostrix", AllowedUIDs: allowed, Log: log}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("hostrix-agent starting", "version", version.String(), "os", plat.ID+" "+plat.VersionID)
	go func() { // not waited for: loading the rule set takes a few seconds
		if err := actions.RefreshWAF(ctx, env); err != nil {
			log.Error("web firewall configuration not refreshed", "err", err)
		}
	}()
	return srv.Serve(ctx)
}

// listenPort is the port of a listen address such as ":2087".
func listenPort(addr string, fallback int) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fallback
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

// firewallRevertCmd undoes a firewall change that was not confirmed in time.
func firewallRevertCmd(args []string) error {
	fs := flag.NewFlagSet("firewall-revert", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/hostrix/hostrix.toml", "path to hostrix.toml")
	_ = fs.Parse(args)
	if os.Geteuid() != 0 {
		return fmt.Errorf("firewall-revert must run as root")
	}
	cfg, err := config.Load(*cfgPath, false)
	if err != nil {
		return err
	}
	plat, err := platform.Detect()
	if err != nil {
		return err
	}
	env := actions.NewEnv(plat, nil)
	env.AdminPort, env.UserPort = listenPort(cfg.API.AdminListen, 2087), listenPort(cfg.API.UserListen, 2083)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return actions.FirewallRevert(ctx, env)
}

func applyUpdate(args []string) error {
	fs := flag.NewFlagSet("apply-update", flag.ExitOnError)
	staged := fs.String("staged", "", "directory with the verified new binaries")
	to := fs.String("version", "", "version being installed")
	cfgPath := fs.String("config", "/etc/hostrix/hostrix.toml", "path to hostrix.toml")
	_ = fs.Parse(args)
	paths := actions.DefaultPaths()
	if os.Geteuid() != 0 || *staged != filepath.Join(paths.UpdateDir, "staged") {
		return fmt.Errorf("apply-update is started by the agent only")
	}
	cfg, err := config.Load(*cfgPath, false)
	if err != nil {
		return err
	}
	a := &selfupdate.Apply{Run: execx.OS{}, BinDir: paths.BinDir, Staged: *staged,
		BackupDir: filepath.Join(paths.UpdateDir, "previous"), StatusPath: filepath.Join(paths.UpdateDir, "status.json"),
		DB: cfg.PanelDB(), From: version.Version, To: *to,
		Healthy: func(ctx context.Context) error { return panelHealthy(ctx, cfg) }}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	return a.Do(ctx)
}

// panelHealthy waits until both services have stayed active and the admin port accepts
// connections for several consecutive checks (a crash loop never gets that far).
func panelHealthy(ctx context.Context, cfg config.Config) error {
	_, port, err := net.SplitHostPort(cfg.API.AdminListen)
	if err != nil {
		return err
	}
	good := 0
	for i := 0; i < 45; i++ {
		time.Sleep(2 * time.Second)
		ok := true
		for _, unit := range []string{"hostrix-agent.service", "hostrix-api.service"} {
			res, err := (execx.OS{}).Run(ctx, execx.Cmd{Bin: "systemctl", Args: []string{"is-active", unit}})
			ok = ok && err == nil && res.Code == 0
		}
		if ok {
			c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 2*time.Second)
			if ok = err == nil; ok {
				_ = c.Close()
			}
		}
		if !ok {
			good = 0
			continue
		}
		if good++; good >= 6 {
			return nil
		}
	}
	return fmt.Errorf("the new version did not come up")
}

func phpInstallCmd(args []string) error {
	fs := flag.NewFlagSet("php-install", flag.ExitOnError)
	v := fs.String("version", "", "PHP version to add")
	_ = fs.Parse(args)
	if os.Geteuid() != 0 || !slices.Contains(proto.InstallablePHP, *v) {
		return fmt.Errorf("php-install is started by the agent only")
	}
	plat, err := platform.Detect()
	if err != nil {
		return err
	}
	dir := actions.DefaultPaths().PHPStateDir
	unlock, err := lockInstalls()
	if err != nil {
		return err
	}
	defer unlock()
	if err := actions.WriteInstallState(dir, *v, "installing", ""); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	if err := install.InstallPHP(ctx, install.PHPOptions{Run: execx.OS{}, Version: *v, Plat: plat, Out: os.Stdout}); err != nil {
		msg := err.Error()
		if len(msg) > 1500 {
			msg = "…" + msg[len(msg)-1500:]
		}
		_ = actions.WriteInstallState(dir, *v, "failed", msg)
		return err
	}
	return actions.WriteInstallState(dir, *v, "", "")
}

// lockInstalls lets one panel-started installation run at a time; the others wait as "queued".
// Package setup must not overlap: the mail installer forbids service starts while it runs.
func lockInstalls() (unlock func(), err error) {
	dir := actions.DefaultPaths().PHPStateDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return func() { _ = lock.Close() }, nil
}

func mailInstallCmd(args []string) error {
	fs := flag.NewFlagSet("mail-install", flag.ExitOnError)
	host := fs.String("host", "", "the mail server's host name")
	_ = fs.Parse(args)
	if os.Geteuid() != 0 || mailspec.ServerName(*host) != nil {
		return fmt.Errorf("mail-install is started by the agent only")
	}
	plat, err := platform.Detect()
	if err != nil {
		return err
	}
	unlock, err := lockInstalls()
	if err != nil {
		return err
	}
	defer unlock()
	dir := actions.DefaultPaths().MailStateDir
	if err := actions.WriteInstallState(dir, actions.MailRecord, "installing", ""); err != nil {
		return err
	}
	// stopping the unit cancels the context, so the clean-up (service start ban, services) still runs
	sig, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(sig, time.Hour)
	defer cancel()
	if err := install.InstallMail(ctx, install.MailOptions{Run: execx.OS{}, Host: *host, Plat: plat, Out: os.Stdout}); err != nil {
		msg := err.Error()
		if len(msg) > 1500 {
			msg = "…" + msg[len(msg)-1500:]
		}
		_ = actions.WriteInstallState(dir, actions.MailRecord, "failed", msg)
		return err
	}
	if err := actions.WriteInstallState(dir, actions.MailRecord, "done", ""); err != nil {
		return err
	}
	// webmail follows in its own unit, which waits for this one's lock; e-mail works without it
	if err := actions.QueueWebmail(ctx, execx.OS{}, actions.DefaultPaths()); err != nil {
		fmt.Fprintln(os.Stderr, "webmail was not started:", err)
	}
	return nil
}

// mailUpgradeCmd adds this version's features to the installed mail server.
func mailUpgradeCmd(args []string) error {
	fs := flag.NewFlagSet("mail-upgrade", flag.ExitOnError)
	_ = fs.Parse(args)
	if os.Geteuid() != 0 {
		return fmt.Errorf("mail-upgrade is started by the agent only")
	}
	plat, err := platform.Detect()
	if err != nil {
		return err
	}
	unlock, err := lockInstalls()
	if err != nil {
		return err
	}
	defer unlock()
	dir := actions.DefaultPaths().MailStateDir
	if err := actions.WriteInstallState(dir, actions.MailUpgradeRecord, "installing", ""); err != nil {
		return err
	}
	sig, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(sig, time.Hour)
	defer cancel()
	if err := install.UpgradeMail(ctx, install.MailOptions{Run: execx.OS{}, Plat: plat, Out: os.Stdout}); err != nil {
		msg := err.Error()
		if len(msg) > 1500 {
			msg = "…" + msg[len(msg)-1500:]
		}
		_ = actions.WriteInstallState(dir, actions.MailUpgradeRecord, "failed", msg)
		return err
	}
	return actions.WriteInstallState(dir, actions.MailUpgradeRecord, "done", "")
}

// autoreplyCmd takes one message from Postfix and answers it if its address has an automatic reply.
// A failure defers the message (75, "try again later"): a bounce would reach whoever wrote.
func autoreplyCmd(args []string) int {
	if len(args) != 2 || os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "autoreply is run by Postfix only")
		return 75
	}
	paths := actions.DefaultPaths()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	p := &autoreply.Program{ReplyDir: paths.ReplyDir, StateDir: paths.ReplyStateDir,
		Send: func(ctx context.Context, to string, msg []byte) error {
			// the empty envelope sender: nothing may bounce back or be answered
			res, err := (execx.OS{}).Run(ctx, execx.Cmd{Bin: "sendmail", Args: []string{"-i", "-f", "<>", "--", to}, Stdin: bytes.NewReader(msg)})
			if err != nil {
				return fmt.Errorf("sendmail: %w", err)
			}
			if res.Code != 0 {
				return fmt.Errorf("sendmail failed: %s", res.Stderr)
			}
			return nil
		}}
	if err := p.Deliver(ctx, args[0], args[1], os.Stdin, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "autoreply:", err)
		return 75
	}
	return 0
}

func webmailInstallCmd(args []string) error {
	fs := flag.NewFlagSet("webmail-install", flag.ExitOnError)
	_ = fs.Parse(args)
	if os.Geteuid() != 0 {
		return fmt.Errorf("webmail-install is started by the agent only")
	}
	plat, err := platform.Detect()
	if err != nil {
		return err
	}
	unlock, err := lockInstalls()
	if err != nil {
		return err
	}
	defer unlock()
	dir := actions.DefaultPaths().MailStateDir
	if err := actions.WriteInstallState(dir, actions.WebmailRecord, "installing", ""); err != nil {
		return err
	}
	sig, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(sig, time.Hour)
	defer cancel()
	if err := install.InstallWebmail(ctx, install.MailOptions{Run: execx.OS{}, Plat: plat, Out: os.Stdout}); err != nil {
		msg := err.Error()
		if len(msg) > 1500 {
			msg = "…" + msg[len(msg)-1500:]
		}
		_ = actions.WriteInstallState(dir, actions.WebmailRecord, "failed", msg)
		return err
	}
	return actions.WriteInstallState(dir, actions.WebmailRecord, "done", "")
}

func guardInstallCmd(args []string) error {
	fs := flag.NewFlagSet("guard-install", flag.ExitOnError)
	tool := fs.String("tool", "", "fail2ban, crowdsec or modsecurity")
	cfgPath := fs.String("config", "/etc/hostrix/hostrix.toml", "path to hostrix.toml")
	_ = fs.Parse(args)
	if os.Geteuid() != 0 || !slices.Contains([]string{proto.ToolFail2ban, proto.ToolCrowdSec, proto.ToolModSecurity}, *tool) {
		return fmt.Errorf("guard-install is started by the agent only")
	}
	cfg, err := config.Load(*cfgPath, false)
	if err != nil {
		return err
	}
	plat, err := platform.Detect()
	if err != nil {
		return err
	}
	unlock, err := lockInstalls()
	if err != nil {
		return err
	}
	defer unlock()
	dir := actions.DefaultPaths().GuardDir
	if err := actions.WriteInstallState(dir, *tool, "installing", ""); err != nil {
		return err
	}
	sig, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(sig, time.Hour)
	defer cancel()
	if err := install.InstallGuard(ctx, install.GuardOptions{Run: execx.OS{}, Tool: *tool, Plat: plat, Out: os.Stdout,
		AdminPort: listenPort(cfg.API.AdminListen, 2087), UserPort: listenPort(cfg.API.UserListen, 2083)}); err != nil {
		msg := err.Error()
		if len(msg) > 1500 {
			msg = "…" + msg[len(msg)-1500:]
		}
		_ = actions.WriteInstallState(dir, *tool, "failed", msg)
		return err
	}
	return actions.WriteInstallState(dir, *tool, "done", "")
}

func installCmd(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	dry := fs.Bool("dry-run", false, "print what would be done without changing anything")
	force := fs.Bool("force", false, "reinstall over an existing installation (keys, hostrix.toml and certificates are kept)")
	host := fs.String("hostname", "", "public hostname for the panel certificate (default: system hostname)")
	noDNS := fs.Bool("no-dns", false, "do not enable DNS hosting automatically")
	mail := fs.Bool("mail", false, "also set up the mail server (Postfix, Dovecot, Rspamd; Ubuntu only)")
	binDir := fs.String("bin-dir", "", "directory containing hostrix-api, hostrix-agent, hostrixctl (default: next to this binary)")
	_ = fs.Parse(args)
	return install.Run(context.Background(), install.Options{DryRun: *dry, Force: *force, Hostname: *host, BinDir: *binDir, NoDNS: *noDNS, Mail: *mail, Out: os.Stdout})
}
