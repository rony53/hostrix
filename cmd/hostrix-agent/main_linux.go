//go:build linux

// hostrix-agent is the root daemon that executes whitelisted system actions.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/hostrix/hostrix/internal/agent/actions"
	"github.com/hostrix/hostrix/internal/agent/helper"
	"github.com/hostrix/hostrix/internal/agent/install"
	"github.com/hostrix/hostrix/internal/agent/jailshell"
	"github.com/hostrix/hostrix/internal/agent/platform"
	"github.com/hostrix/hostrix/internal/agent/server"
	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/config"
	"github.com/hostrix/hostrix/internal/crypto"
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
	srv := &server.Server{Env: actions.NewEnv(plat, txn.NewJournal(filepath.Join(jdir, "journal.jsonl"))), Registry: actions.Registry(),
		Key: key[:], Socket: cfg.Agent.Socket, SocketGroup: "hostrix", AllowedUIDs: allowed, Log: log}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("hostrix-agent starting", "version", version.String(), "os", plat.ID+" "+plat.VersionID)
	return srv.Serve(ctx)
}

func installCmd(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	dry := fs.Bool("dry-run", false, "print what would be done without changing anything")
	force := fs.Bool("force", false, "overwrite an existing installation's configuration")
	host := fs.String("hostname", "", "public hostname for the panel certificate (default: system hostname)")
	binDir := fs.String("bin-dir", "", "directory containing hostrix-api, hostrix-agent, hostrixctl (default: next to this binary)")
	_ = fs.Parse(args)
	return install.Run(context.Background(), install.Options{DryRun: *dry, Force: *force, Hostname: *host, BinDir: *binDir, Out: os.Stdout})
}
