package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/hostrix/hostrix/db"
	"github.com/hostrix/hostrix/internal/agentclient"
	"github.com/hostrix/hostrix/internal/audit"
	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/config"
	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
)

const cfgPath = "/etc/hostrix/hostrix.toml"

func runLocal(args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return fmt.Errorf("missing local subcommand")
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("local commands must be run as root")
	}
	cfg, err := config.Load(cfgPath, false)
	if err != nil {
		return err
	}
	switch args[0] {
	case "reset-admin":
		return resetAdmin(cfg, args[1:])
	case "doctor":
		return doctor(cfg)
	}
	return fmt.Errorf("unknown local subcommand %q", args[0])
}

// resetAdmin sets a new random password for an admin account, revokes its sessions and
// optionally disables 2FA. This is the break-glass path when the admin is locked out.
func resetAdmin(cfg config.Config, args []string) error {
	fs := flag.NewFlagSet("reset-admin", flag.ContinueOnError)
	user := fs.String("user", "admin", "admin username")
	no2fa := fs.Bool("disable-2fa", false, "also disable two-factor authentication")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	st, err := store.Open(cfg.PanelDB())
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	u, err := st.GetUserByUsername(ctx, *user)
	if err != nil {
		return fmt.Errorf("user %q not found", *user)
	}
	if u.Role != "admin" {
		return fmt.Errorf("%q is not an administrator", *user)
	}
	pw := crypto.RandomPassword(20)
	hash, err := auth.Hash(pw, auth.DefaultParams)
	if err != nil {
		return err
	}
	if err := st.SetPassword(ctx, u.ID, hash); err != nil {
		return err
	}
	if err := st.DeleteUserSessions(ctx, u.ID); err != nil {
		return err
	}
	if *no2fa {
		if err := st.DisableTOTP(ctx, u.ID); err != nil {
			return err
		}
		_ = st.ReplaceRecoveryCodes(ctx, u.ID, nil)
	}
	_ = st.SetUserStatus(ctx, u.ID, "active", nil)
	// record the break-glass action in the audit trail
	if as, err := store.Open(cfg.AuditDB()); err == nil {
		if err := as.Migrate(ctx, db.Audit, "audit_migrations"); err == nil {
			if al, err := audit.New(as); err == nil {
				_ = al.Write(ctx, audit.Entry{ActorName: "root(local)", Action: "auth.reset_admin", TargetType: "user",
					TargetID: *user, Detail: map[string]any{"disable_2fa": *no2fa}})
			}
		}
		_ = as.Close()
	}
	fmt.Printf("New password for %s: %s\n(sign in and change it; all existing sessions were revoked)\n", *user, pw)
	return nil
}

func doctor(cfg config.Config) error {
	ok := true
	check := func(name string, err error) {
		if err != nil {
			ok = false
			fmt.Printf("  FAIL  %-34s %v\n", name, err)
			return
		}
		fmt.Printf("  ok    %s\n", name)
	}
	fmt.Println("Hostrix doctor")
	check("config readable", nil)
	for _, f := range []struct {
		path string
		max  os.FileMode
	}{{cfg.Agent.KeyFile, 0o440}, {cfg.Security.MasterKeyFile, 0o400}, {cfg.API.TLSKey, 0o440}} {
		st, err := os.Stat(f.path)
		if err == nil && st.Mode().Perm()&^f.max != 0 {
			err = fmt.Errorf("mode %o is more permissive than %o", st.Mode().Perm(), f.max)
		}
		check("file "+filepath.Base(f.path)+" permissions", err)
	}
	st, err := store.Open(cfg.PanelDB())
	if err == nil {
		var n int
		err = st.DB.QueryRow(`SELECT count(*) FROM users WHERE role='admin' AND status='active'`).Scan(&n)
		if err == nil && n == 0 {
			err = fmt.Errorf("no active administrator")
		}
		_ = st.Close()
	}
	check("panel database + admin account", err)
	if b, err := os.ReadFile(cfg.API.TLSCert); err == nil {
		blk, _ := pem.Decode(b)
		if blk != nil {
			if c, perr := x509.ParseCertificate(blk.Bytes); perr == nil {
				left := time.Until(c.NotAfter)
				var e error
				if left < 14*24*time.Hour {
					e = fmt.Errorf("panel certificate expires in %d days", int(left.Hours()/24))
				}
				check("panel certificate validity", e)
			}
		}
	} else {
		check("panel certificate readable", err)
	}
	if k, err := crypto.LoadKey(cfg.Agent.KeyFile); err == nil {
		var out map[string]string
		err = agentclient.New(cfg.Agent.Socket, k[:]).Call(context.Background(), proto.ActPing,
			proto.Actor{Username: "root(local)", Role: "admin"}, struct{}{}, &out)
		check("agent responds on socket", err)
	} else {
		check("agent key readable", err)
	}
	for _, addr := range []string{cfg.API.AdminListen, cfg.API.UserListen} {
		conn, err := net.DialTimeout("tcp", "127.0.0.1"+addr, 3*time.Second) // listening check only; no TLS session
		if err == nil {
			_ = conn.Close()
		}
		check("panel listening on "+addr, err)
	}
	if !ok {
		return fmt.Errorf("one or more checks failed")
	}
	fmt.Println("All checks passed.")
	return nil
}
