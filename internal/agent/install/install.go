// Package install implements `hostrix-agent install`: a fresh-server setup that is safe to
// preview (--dry-run) and refuses to overwrite an existing installation unless --force.
package install

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hostrix/hostrix/db"
	"github.com/hostrix/hostrix/deploy"
	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/platform"
	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/config"
	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/store"
)

type Options struct {
	DryRun   bool
	Force    bool
	Hostname string
	BinDir   string // where the three binaries are; default: directory of this executable
	NoDNS    bool   // do not enable DNS hosting automatically
	Mail     bool   // also set up the mail server (Postfix, Dovecot, Rspamd)
	Out      io.Writer
	Run      execx.Runner // injectable for tests
	Cfg      *config.Config
	// Root of the filesystem to install into ("" = "/"); used by tests only.
	Root string
}

type installer struct {
	Options
	mailReady    bool // the mail server was configured
	livePanel    bool // adding mail to a running panel: other services must be left alone
	cfg          config.Config
	plat         platform.Info
	pw           string // generated admin password (printed once)
	host         string
	webmailReady bool // webmail was configured
	// replaced by tests, which cannot look up or give files to system users
	owner  func() (uid, gid int, err error) // the hostrix user and group
	lookup func(string) ([2]int, error)
	chown  func(path string, uid, gid int) error
	// how often and how long to wait for a busy package manager; zero means the defaults
	lockPoll, lockWait time.Duration
}

func (o *Options) p(format string, a ...any) { fmt.Fprintf(o.Out, format+"\n", a...) }

const (
	binDest   = "/usr/local/hostrix/bin"
	unitDir   = "/etc/systemd/system"
	adminName = "admin"
)

// Run performs the installation.
func Run(ctx context.Context, o Options) error {
	if o.Out == nil {
		o.Out = os.Stdout
	}
	if o.Run == nil {
		o.Run = execx.OS{}
	}
	in := &installer{Options: o, cfg: config.Default()}
	if o.Cfg != nil {
		in.cfg = *o.Cfg
	}
	steps := []struct {
		name string
		fn   func(context.Context) error
	}{
		{"check platform and privileges", in.preflight},
		{"install system packages (nginx, PHP-FPM, MariaDB, PowerDNS, FTP, SSH)", in.packages},
		{"create system user and directories", in.usersAndDirs},
		{"configure nginx and PHP-FPM", in.webStack},
		{"install binaries", in.binaries},
		{"generate secret keys", in.keys},
		{"generate self-signed panel certificate", in.tls},
		{"configure MariaDB, phpMyAdmin, PowerDNS, FTP and SSH", in.dataServices},
		{"set up e-mail (only with --mail)", in.mailServer},
		{"set up webmail (comes with e-mail)", in.webmailStep},
		{"write configuration", in.writeConfig},
		{"initialise databases and create the admin account", in.database},
		{"install and start systemd services", in.services},
	}
	for i, s := range steps {
		in.p("[%d/%d] %s", i+1, len(steps), s.name)
		if o.DryRun && i > 0 {
			continue // only preflight runs in a dry run
		}
		if err := s.fn(ctx); err != nil {
			return fmt.Errorf("step %q failed: %w\nNothing further was changed; fix the problem and re-run with --force", s.name, err)
		}
	}
	if o.DryRun {
		in.p("\nDry run complete: no changes were made.")
		return nil
	}
	in.summary()
	return nil
}

func (in *installer) path(p string) string { return filepath.Join(in.Root, p) }

func (in *installer) preflight(ctx context.Context) error {
	var err error
	if in.plat, err = platform.Detect(); err != nil {
		return err
	}
	if err := in.plat.Supported(); err != nil {
		return err
	}
	in.p("      detected %s %s (%s family)", in.plat.ID, in.plat.VersionID, in.plat.Family)
	if os.Geteuid() != 0 && in.Root == "" && !in.DryRun {
		return fmt.Errorf("must be run as root")
	}
	conf := in.confPath()
	if _, err := os.Stat(in.path(conf)); err == nil {
		if !in.Force {
			return fmt.Errorf("%s already exists: this server looks installed (use --force to reinstall)", conf)
		}
		if err := in.loadExisting(in.path(conf)); err != nil {
			return err
		}
	}
	if in.host = in.Hostname; in.host == "" {
		in.host, _ = os.Hostname()
	}
	return nil
}

func (in *installer) packages(ctx context.Context) error {
	var bin string
	args := []string{"install", "-y", "acl", "quota", "ca-certificates", "nginx", "mariadb-server", "pdns-server", "pure-ftpd", "openssh-server", "bubblewrap", "nftables"}
	if in.plat.Family == "debian" {
		bin = "apt-get"
		args = append(args, "php-fpm", "php-cli", "php-mysql", "php-curl", "php-mbstring", "php-xml", "php-zip", "php-gd", "php-intl", "pdns-backend-sqlite3")
		// Fresh images often ship without package lists.
		if res, err := in.runUnlocked(ctx, execx.Cmd{Bin: bin, Args: []string{"update"}, Timeout: 5 * time.Minute}, ""); err != nil || res.Code != 0 {
			return fmt.Errorf("apt-get update failed: %v %s", fmt.Sprint(err), res.Stderr)
		}
		args = append([]string{"-o", "Dpkg::Options::=--force-confold"}, args...)
		preseed := "phpmyadmin phpmyadmin/dbconfig-install boolean false\nphpmyadmin phpmyadmin/reconfigure-webserver multiselect none\n"
		if res, err := in.runUnlocked(ctx, execx.Cmd{Bin: "debconf-set-selections"}, preseed); err != nil || res.Code != 0 {
			return fmt.Errorf("debconf preseed failed: %v %s", fmt.Sprint(err), res.Stderr)
		}
		// Packages must not start services with their default (unsafe or conflicting) configuration:
		// we configure each service first and start it explicitly. policy-rc.d (exit 101) forbids starts.
		// Written only after any waiting above, so other package runs are not affected meanwhile.
		policy := in.path("/usr/sbin/policy-rc.d")
		if err := os.WriteFile(policy, []byte("#!/bin/sh\nexit 101\n"), 0o755); err == nil {
			defer func() { _ = os.Remove(policy) }()
		}
	} else {
		bin = "dnf"
		args = append(args, "php-fpm", "php-cli", "php-mysqlnd", "php-mbstring", "php-xml", "php-gd", "php-intl", "php-opcache", "pdns-backend-sqlite")
	}
	res, err := in.runUnlocked(ctx, execx.Cmd{Bin: bin, Args: args, Timeout: 15 * time.Minute}, "")
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("%s failed (exit %d): %s", bin, res.Code, aptReason(res))
	}
	if in.plat.Family == "debian" { // phpMyAdmin: no Apache/lighttpd pulled in through "recommends"
		res, err := in.runUnlocked(ctx, execx.Cmd{Bin: bin, Args: []string{"-o", "Dpkg::Options::=--force-confold", "install", "-y", "--no-install-recommends", "phpmyadmin"}, Timeout: 10 * time.Minute}, "")
		if err != nil || res.Code != 0 {
			return fmt.Errorf("phpmyadmin install failed: %v %s", fmt.Sprint(err), aptReason(res))
		}
	}
	in.optionalPackages(ctx, bin)
	return nil
}

// aptReason joins both outputs: apt names the conflicting packages on stdout, while stderr only
// carries the summary line ("you have held broken packages").
func aptReason(res execx.Result) string {
	out := strings.TrimSpace(strings.TrimSpace(res.Stdout) + "\n" + strings.TrimSpace(res.Stderr))
	if len(out) > 3000 {
		out = "…" + out[len(out)-3000:]
	}
	return out
}

// optionalPackages installs what only Git deploy and Node.js applications need. Programs that are
// already there are left alone (a server may get Node.js from another source whose packages conflict
// with the distribution's), and a failure never stops the installation of the panel.
func (in *installer) optionalPackages(ctx context.Context, bin string) {
	missing := func(path string) bool {
		_, err := os.Stat(in.path(path))
		return err != nil
	}
	install := func(feature string, pkgs ...string) {
		if len(pkgs) == 0 {
			return
		}
		args := []string{"install", "-y"}
		if bin == "apt-get" {
			args = append([]string{"-o", "Dpkg::Options::=--force-confold"}, args...)
		}
		res, err := in.runUnlocked(ctx, execx.Cmd{Bin: bin, Args: append(args, pkgs...), Timeout: 10 * time.Minute}, "")
		if err == nil && res.Code == 0 {
			return
		}
		reason := aptReason(res)
		if err != nil {
			reason = err.Error()
		}
		in.p("      WARNING: could not install %s; %s will not work until it is installed. The installation continues.\n%s",
			strings.Join(pkgs, " "), feature, reason)
	}
	var git, node []string
	if missing("/usr/bin/git") {
		git = []string{"git"}
	}
	if missing("/usr/bin/node") {
		node = append(node, "nodejs")
	}
	if missing("/usr/bin/npm") {
		node = append(node, "npm")
	}
	var composer []string
	if missing("/usr/bin/composer") && missing("/usr/local/bin/composer") {
		composer = []string{"composer", "unzip"}
	}
	install("Composer", composer...)
	if bin == "apt-get" {
		install("Laravel PHP extensions", "php-bcmath", "php-sqlite3")
	} else {
		install("Laravel PHP extensions", "php-bcmath", "php-pdo")
	}
	install("Git deploy", git...)
	install("Node.js applications", node...)
}

func (in *installer) exists(ctx context.Context, dbname, key string) bool {
	res, err := in.Run.Run(ctx, execx.Cmd{Bin: "getent", Args: []string{dbname, key}})
	return err == nil && res.Code == 0
}

func (in *installer) usersAndDirs(ctx context.Context) error {
	if !in.exists(ctx, "group", "hostrix") {
		if res, err := in.Run.Run(ctx, execx.Cmd{Bin: "groupadd", Args: []string{"--system", "hostrix"}}); err != nil || res.Code != 0 {
			return fmt.Errorf("groupadd hostrix failed: %v %s", fmt.Sprint(err), res.Stderr)
		}
	}
	if !in.exists(ctx, "passwd", "hostrix") {
		res, err := in.Run.Run(ctx, execx.Cmd{Bin: "useradd", Args: []string{"--system", "--gid", "hostrix",
			"--home-dir", in.cfg.Paths.DataDir, "--no-create-home", "--shell", "/usr/sbin/nologin", "hostrix"}})
		if err != nil || res.Code != 0 {
			return fmt.Errorf("useradd hostrix failed: %v %s", fmt.Sprint(err), res.Stderr)
		}
	}
	uid, gid, err := in.hostrixIDs()
	if err != nil {
		return err
	}
	c := in.cfg
	dirs := []struct {
		path     string
		mode     os.FileMode
		uid, gid int
	}{
		{c.Paths.EtcDir, 0o750, 0, gid},
		{filepath.Join(c.Paths.EtcDir, "tls"), 0o750, 0, gid},
		// 0751: the web user may traverse (to reach acme-webroot) but not list; every file inside is 0600
		{c.Paths.DataDir, 0o751, uid, gid},
		{filepath.Join(c.Paths.DataDir, "agent"), 0o700, 0, 0},
		{filepath.Join(c.Paths.DataDir, "acme-webroot"), 0o755, uid, gid},
		{c.Paths.LogDir, 0o750, uid, gid},
		{binDest, 0o755, 0, 0},
	}
	for _, d := range dirs {
		p := in.path(d.path)
		if err := os.MkdirAll(p, d.mode); err != nil {
			return err
		}
		if err := os.Chmod(p, d.mode); err != nil {
			return err
		}
		if err := os.Chown(p, d.uid, d.gid); err != nil {
			return err
		}
	}
	return nil
}

func (in *installer) hostrixIDs() (uid, gid int, err error) {
	if in.owner != nil {
		return in.owner()
	}
	u, err := user.Lookup("hostrix")
	if err != nil {
		return 0, 0, err
	}
	uid, _ = strconv.Atoi(u.Uid)
	gid, _ = strconv.Atoi(u.Gid)
	return
}

func (in *installer) binaries(ctx context.Context) error {
	src := in.BinDir
	if src == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		src = filepath.Dir(exe)
	}
	for _, name := range []string{"hostrix-api", "hostrix-agent", "hostrixctl"} {
		if err := copyFile(filepath.Join(src, name), in.path(filepath.Join(binDest, name)), 0o755); err != nil {
			return fmt.Errorf("copy %s: %w", name, err)
		}
	}
	link := in.path("/usr/local/bin/hostrixctl")
	_ = os.Remove(link)
	return os.Symlink(filepath.Join(binDest, "hostrixctl"), link)
}

func copyFile(src, dst string, mode os.FileMode) error {
	if filepath.Clean(src) == filepath.Clean(dst) {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func (in *installer) keys(ctx context.Context) error {
	uid, gid, err := in.hostrixIDs()
	if err != nil {
		return err
	}
	if err := in.writeKey(in.path(in.cfg.Agent.KeyFile), 0o440, in.rootUID(), gid); err != nil { // root rw, hostrix r
		return err
	}
	master := in.path(in.cfg.Security.MasterKeyFile)
	if ok, err := hasContent(master); err != nil {
		return err
	} else if !ok {
		if used, _ := hasContent(in.path(in.cfg.PanelDB())); used {
			in.p("      WARNING: this panel has a database but no %s. A new key is created; two-factor secrets,\n      mail signing keys and other values encrypted with the old key stay unreadable unless you restore it.", master)
		}
	}
	return in.writeKey(master, 0o400, uid, gid)
}

// writeConfig creates hostrix.toml. An existing file belongs to the administrator and is left as
// it is; only its owner and mode are put back.
func (in *installer) writeConfig(ctx context.Context) error {
	_, gid, err := in.hostrixIDs()
	if err != nil {
		return err
	}
	p := in.path(in.confPath())
	keep, err := hasContent(p)
	if err != nil {
		return err
	}
	if !keep {
		b, err := in.cfg.Marshal()
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(p, b, 0o640); err != nil {
			return err
		}
	}
	if err := os.Chmod(p, 0o640); err != nil {
		return err
	}
	return os.Chown(p, in.rootUID(), gid)
}

func (in *installer) database(ctx context.Context) error {
	uid, gid, err := in.hostrixIDs()
	if err != nil {
		return err
	}
	pdb, adb := in.path(in.cfg.PanelDB()), in.path(in.cfg.AuditDB())
	st, err := store.Open(pdb)
	if err != nil {
		return err
	}
	if err := st.Migrate(ctx, db.Panel, "migrations"); err != nil {
		_ = st.Close()
		return err
	}
	as, err := store.Open(adb)
	if err != nil {
		_ = st.Close()
		return err
	}
	if err := as.Migrate(ctx, db.Audit, "audit_migrations"); err != nil {
		_ = st.Close()
		_ = as.Close()
		return err
	}
	_ = as.Close()

	if _, err := st.GetUserByUsername(ctx, adminName); err == nil {
		in.p("      admin account already exists; leaving it unchanged")
	} else {
		in.pw = crypto.RandomPassword(20)
		hash, err := auth.Hash(in.pw, auth.DefaultParams)
		if err != nil {
			_ = st.Close()
			return err
		}
		if _, err := st.CreateUser(ctx, store.NewUser{Username: adminName, Email: adminName + "@" + in.host, PasswordHash: hash, Role: "admin"}); err != nil {
			_ = st.Close()
			return err
		}
	}
	if in.mailReady { // never switched off here: an upgrade without --mail keeps a working mail server
		if err := st.SetSetting(ctx, "mail.enabled", "1"); err != nil {
			_ = st.Close()
			return err
		}
	}
	if in.webmailReady {
		if err := st.SetSetting(ctx, "webmail.enabled", "1"); err != nil {
			_ = st.Close()
			return err
		}
	}
	if err := in.enableDNS(ctx, st, localIPs()); err != nil {
		_ = st.Close()
		return err
	}
	_ = st.Close()
	// SQLite WAL side files must be owned by the API user too.
	matches, _ := filepath.Glob(pdb + "*")
	am, _ := filepath.Glob(adb + "*")
	for _, f := range append(matches, am...) {
		if err := os.Chown(f, uid, gid); err != nil {
			return err
		}
		_ = os.Chmod(f, 0o600)
	}
	return nil
}

func (in *installer) services(ctx context.Context) error {
	for _, name := range []string{"hostrix-agent.service", "hostrix-api.service"} {
		b, err := deploy.Systemd.ReadFile("systemd/" + name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(in.path(filepath.Join(unitDir, name)), b, 0o644); err != nil {
			return err
		}
	}
	if in.Root != "" {
		return nil // test mode: do not touch the host's systemd
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "--now", "hostrix-agent.service"}, {"enable", "--now", "hostrix-api.service"}} {
		res, err := in.Run.Run(ctx, execx.Cmd{Bin: "systemctl", Args: args, Timeout: time.Minute})
		if err != nil || res.Code != 0 {
			return fmt.Errorf("systemctl %v failed: %v %s", args, fmt.Sprint(err), res.Stderr)
		}
	}
	return nil
}

func (in *installer) summary() {
	ip := primaryIP()
	in.p("\n==============================================================")
	in.p(" Hostrix is installed.")
	in.p("")
	in.p("   Admin panel : https://%s%s   (self-signed certificate)", ip, in.cfg.API.AdminListen)
	in.p("   User panel  : https://%s%s", ip, in.cfg.API.UserListen)
	if in.pw != "" {
		in.p("   Username    : %s", adminName)
		in.p("   Password    : %s", in.pw)
		in.p("")
		in.p(" Save this password now: it is shown only once.")
		in.p(" Recover access later with:  hostrixctl local reset-admin")
	}
	in.p(" Next: sign in, enable two-factor authentication, change the password,")
	in.p(" and open ports 2083/2087 in your firewall if one is active.")
	in.p("==============================================================")
}

// lookupUser returns {uid, gid} of a system user.
func lookupUser(name string) ([2]int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return [2]int{}, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return [2]int{uid, gid}, nil
}
