// ronbd-api is the unprivileged panel API + embedded UI.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ronbd/ronbd/db"
	"github.com/ronbd/ronbd/internal/acme"
	"github.com/ronbd/ronbd/internal/agentclient"
	"github.com/ronbd/ronbd/internal/api"
	"github.com/ronbd/ronbd/internal/audit"
	"github.com/ronbd/ronbd/internal/config"
	"github.com/ronbd/ronbd/internal/crypto"
	"github.com/ronbd/ronbd/internal/store"
	"github.com/ronbd/ronbd/internal/sysinfo"
	"github.com/ronbd/ronbd/internal/version"
	"github.com/ronbd/ronbd/web"
)

func main() {
	cfgPath := flag.String("config", "/etc/ronbd/ronbd.toml", "path to ronbd.toml")
	showVer := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVer {
		fmt.Println(version.String())
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(log, *cfgPath); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, cfgPath string) error {
	if os.Geteuid() == 0 {
		return fmt.Errorf("refusing to run as root: the API must be unprivileged")
	}
	cfg, err := config.Load(cfgPath, false)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(cfg.PanelDB())
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx, db.Panel, "migrations"); err != nil {
		return err
	}
	as, err := store.Open(cfg.AuditDB())
	if err != nil {
		return err
	}
	defer func() { _ = as.Close() }()
	if err := as.Migrate(ctx, db.Audit, "audit_migrations"); err != nil {
		return err
	}
	al, err := audit.New(as)
	if err != nil {
		return err
	}
	master, err := crypto.LoadKey(cfg.Security.MasterKeyFile)
	if err != nil {
		return fmt.Errorf("master key: %w", err)
	}
	agentKey, err := crypto.LoadKey(cfg.Agent.KeyFile)
	if err != nil {
		return fmt.Errorf("agent key: %w", err)
	}

	sampler := sysinfo.NewSampler()
	go sampler.Run(ctx, 2*time.Second)
	go func() { // housekeeping
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := st.PurgeExpiredSessions(ctx); err != nil {
					log.Warn("session purge failed", "err", err)
				}
			}
		}
	}()

	srv := api.New(api.Deps{Store: st, Audit: al, Agent: agentclient.New(cfg.Agent.Socket, agentKey[:]), Key: master,
		Cfg: cfg, Sampler: sampler, Log: log, UI: web.FS(), Issuer: &acme.Issuer{Store: st, Key: master}})
	go srv.RunRenewals(ctx)
	go srv.RunBackups(ctx)
	go srv.RunUsage(ctx)
	log.Info("ronbd-api starting", "version", version.String())
	return srv.ListenAndServe(ctx)
}
