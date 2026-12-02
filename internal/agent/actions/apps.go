package actions

// Node.js applications run as systemd services: the account's user and resource slice, a sandbox
// that shows no other home, and permission to listen only on the assigned port.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/appspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

const maxApps = 50

func appUnit(uid, id int64) string { return fmt.Sprintf("hostrix-app-u%d-%d", uid, id) }

type appFiles struct{ env, service string }

// sandbox lists the properties shared by application services and package installs.
func (e *Env) sandbox(o proto.Owner) []string {
	home := filepath.Join(e.Paths.HomeBase, o.Username)
	return []string{
		"User=" + o.Username, "Group=" + o.Username, fmt.Sprintf("Slice=user-%d.slice", o.UID),
		"NoNewPrivileges=yes", "PrivateTmp=yes", "PrivateDevices=yes", "ProtectSystem=strict",
		"TemporaryFileSystem=" + e.Paths.HomeBase + ":ro", "BindPaths=" + home, "InaccessiblePaths=-/etc/hostrix",
	}
}

func (e *Env) renderApp(o proto.Owner, a proto.AppUnit) (appFiles, error) {
	var f appFiles
	if a.ID <= 0 {
		return f, fmt.Errorf("%w: invalid application id", validate.ErrInvalid)
	}
	dir, err := appspec.Dir(a.Dir)
	if err != nil {
		return f, err
	}
	entry, err := appspec.Entry(a.Entry)
	if err != nil {
		return f, err
	}
	if err := appspec.Port(a.Port); err != nil {
		return f, err
	}
	if err := appspec.Env(a.Env); err != nil {
		return f, err
	}
	keys := make([]string, 0, len(a.Env))
	for k := range a.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var env strings.Builder
	env.WriteString("# Managed by Hostrix.\n")
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	for _, k := range keys {
		env.WriteString(k + `="` + quote.Replace(a.Env[k]) + "\"\n")
	}
	f.env = env.String()
	home := filepath.Join(e.Paths.HomeBase, o.Username)
	root := filepath.Join(home, dir)
	f.service = fmt.Sprintf(`# Managed by Hostrix. Do not edit.
[Unit]
Description=Hostrix Node.js application %[1]d of %[2]s
After=network.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
%[3]s
WorkingDirectory=%[4]s
Environment=HOME=%[5]s NODE_ENV=production PORT=%[6]d
EnvironmentFile=%[7]s
ExecStart=/usr/bin/node %[8]s
Restart=on-failure
RestartSec=3
SocketBindAllow=tcp:%[6]d
SocketBindDeny=any
UMask=0027

[Install]
WantedBy=multi-user.target
`, a.ID, o.Username, strings.Join(e.sandbox(o), "\n"), root, home, a.Port, e.appEnvPath(o.UID, a.ID), filepath.Join(root, entry))
	return f, nil
}

func (e *Env) appEnvPath(uid, id int64) string {
	return filepath.Join(e.Paths.AppDir, fmt.Sprintf("u%d-%d.env", uid, id))
}

func (e *Env) installedApps(uid int64) []string {
	matches, _ := filepath.Glob(filepath.Join(e.Paths.SystemdDir, fmt.Sprintf("hostrix-app-u%d-*.service", uid)))
	var out []string
	for _, m := range matches {
		out = append(out, strings.TrimSuffix(filepath.Base(m), ".service"))
	}
	return out
}

func (e *Env) removeAppUnit(ctx context.Context, unit string) error {
	if _, err := e.run(ctx, "systemctl", "disable", "--now", unit+".service"); err != nil {
		return err
	}
	env := filepath.Join(e.Paths.AppDir, strings.TrimPrefix(unit, "hostrix-app-")+".env")
	for _, p := range []string{filepath.Join(e.Paths.SystemdDir, unit+".service"), env} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func (e *Env) removeAccountApps(ctx context.Context, uid int64) []string {
	var warnings []string
	units := e.installedApps(uid)
	for _, u := range units {
		if err := e.removeAppUnit(ctx, u); err != nil {
			warnings = append(warnings, "application: "+err.Error())
		}
	}
	if len(units) > 0 {
		if _, err := e.run(ctx, "systemctl", "daemon-reload"); err != nil {
			warnings = append(warnings, "applications: "+err.Error())
		}
	}
	return warnings
}

// resetFailed clears systemd's start limit, so that a corrected application can be started at once
// after crashing repeatedly. It fails harmlessly for a unit that has never failed or is not loaded.
func (e *Env) resetFailed(ctx context.Context, unit string) {
	_, _ = e.Run.Run(ctx, cmd("systemctl", "reset-failed", unit))
}

func appSync(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.AppSyncArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	if len(a.Apps) > maxApps {
		return nil, fmt.Errorf("%w: too many applications", validate.ErrInvalid)
	}
	wanted := map[string]appFiles{}
	ids := map[string]int64{}
	var order []string
	for _, app := range a.Apps { // validate everything before touching anything
		f, err := e.renderApp(a.Owner, app)
		if err != nil {
			return nil, err
		}
		name := appUnit(a.Owner.UID, app.ID)
		if _, dup := wanted[name]; dup {
			return nil, fmt.Errorf("%w: duplicate application id", validate.ErrInvalid)
		}
		wanted[name], ids[name] = f, app.ID
		order = append(order, name)
	}
	defer e.Locks.Lock(fmt.Sprintf("apps:%d", a.Owner.UID))()
	reload := false
	for _, unit := range e.installedApps(a.Owner.UID) {
		if _, keep := wanted[unit]; !keep {
			if err := e.removeAppUnit(ctx, unit); err != nil {
				return nil, err
			}
			reload = true
		}
	}
	if len(order) > 0 {
		if err := os.MkdirAll(e.Paths.AppDir, 0o700); err != nil {
			return nil, err
		}
	}
	changed := map[string]bool{}
	for _, unit := range order {
		envChanged, err := writeIfChanged(e.appEnvPath(a.Owner.UID, ids[unit]), wanted[unit].env, 0o600) // may hold secrets
		if err != nil {
			return nil, err
		}
		unitChanged, err := writeIfChanged(filepath.Join(e.Paths.SystemdDir, unit+".service"), wanted[unit].service, 0o644)
		if err != nil {
			return nil, err
		}
		changed[unit] = envChanged || unitChanged
		reload = reload || unitChanged
	}
	if reload {
		if _, err := e.run(ctx, "systemctl", "daemon-reload"); err != nil {
			return nil, err
		}
	}
	for _, unit := range order {
		e.resetFailed(ctx, unit+".service")
		if _, err := e.run(ctx, "systemctl", "enable", "--now", unit+".service"); err != nil {
			return nil, err
		}
		if changed[unit] {
			if _, err := e.run(ctx, "systemctl", "restart", unit+".service"); err != nil {
				return nil, err
			}
		}
	}
	return proto.ActionResult{}, nil
}

func appControl(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.AppControlArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	if a.ID <= 0 {
		return nil, fmt.Errorf("%w: invalid application id", validate.ErrInvalid)
	}
	unit := appUnit(a.Owner.UID, a.ID) + ".service" // built from the caller's own uid: no other unit is reachable
	switch a.Op {
	case "status":
		res, err := e.Run.Run(ctx, cmd("systemctl", "is-active", unit))
		if err != nil {
			return nil, err
		}
		return proto.AppResult{State: strings.TrimSpace(res.Stdout)}, nil
	case "restart":
		e.resetFailed(ctx, unit)
		if _, err := e.run(ctx, "systemctl", "restart", unit); err != nil {
			return nil, err
		}
		return proto.AppResult{}, nil
	case "logs":
		res, err := e.run(ctx, "journalctl", "--unit", unit, "--lines", "200", "--no-pager", "--output", "short-iso")
		if err != nil {
			return nil, err
		}
		return proto.AppResult{Output: res.Stdout}, nil
	case "install":
		dir, err := appspec.Dir(a.Dir)
		if err != nil {
			return nil, err
		}
		home := filepath.Join(e.Paths.HomeBase, a.Owner.Username)
		defer e.Locks.Lock(fmt.Sprintf("npm:%d", a.Owner.UID))()
		args := []string{fmt.Sprintf("--unit=hostrix-npm-u%d-%d", a.Owner.UID, a.ID), "--wait", "--collect", "--pipe", "--quiet",
			"--property=RuntimeMaxSec=100", "--property=WorkingDirectory=" + filepath.Join(home, dir), "--setenv=HOME=" + home}
		for _, p := range e.sandbox(a.Owner) {
			args = append(args, "--property="+p)
		}
		args = append(args, "/usr/bin/npm", "install", "--omit=dev", "--no-audit", "--no-fund")
		res, err := e.Run.Run(ctx, execx.Cmd{Bin: "systemd-run", Args: args, Timeout: 105 * time.Second})
		if err != nil {
			return nil, err
		}
		out := strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
		if res.Code != 0 {
			return nil, perr(proto.CodeInvalid, "npm install failed: %s", tail(out, 1500))
		}
		return proto.AppResult{Output: tail(out, 4000)}, nil
	}
	return nil, fmt.Errorf("%w: unknown operation", validate.ErrInvalid)
}

func tail(s string, n int) string {
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}
