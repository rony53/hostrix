package actions

// Scheduled jobs run as systemd timers rather than crontabs: each job runs as the account's user,
// inside the account's resource slice, in a sandbox that shows no other home directory.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hostrix/hostrix/internal/cronspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

const maxCronJobs = 200

func cronUnit(uid, id int64) string { return fmt.Sprintf("hostrix-cron-u%d-%d", uid, id) }

type cronFiles struct{ script, service, timer string }

// renderCron builds the three files of one job. Everything interpolated into a unit file is
// either validated (user name, numbers) or produced here (calendar expressions); the command
// itself only ever reaches the script, never a unit file.
func (e *Env) renderCron(o proto.Owner, j proto.CronJob) (cronFiles, error) {
	var f cronFiles
	if j.ID <= 0 {
		return f, fmt.Errorf("%w: invalid job id", validate.ErrInvalid)
	}
	command, err := cronspec.Command(j.Command)
	if err != nil {
		return f, err
	}
	calendar, err := cronspec.OnCalendar(j.Schedule)
	if err != nil {
		return f, err
	}
	home := filepath.Join(e.Paths.HomeBase, o.Username)
	script := filepath.Join(e.Paths.CronDir, fmt.Sprintf("u%d-%d.sh", o.UID, j.ID))
	// the log is opened by the script, as the user: a root-opened log path could be redirected
	// anywhere with a symlink planted in the home
	f.script = fmt.Sprintf(`#!/bin/sh
# Managed by Hostrix. Do not edit.
mkdir -p "$HOME/logs"
exec >>"$HOME/logs/cron-%d.log" 2>&1
echo "--- $(date -u '+%%Y-%%m-%%dT%%H:%%M:%%SZ')"
`, j.ID) + command + "\n"
	f.service = fmt.Sprintf(`# Managed by Hostrix. Do not edit.
[Unit]
Description=Hostrix scheduled job %[1]d of %[2]s

[Service]
Type=oneshot
User=%[2]s
Group=%[2]s
Slice=user-%[3]d.slice
WorkingDirectory=%[4]s
Environment=HOME=%[4]s USER=%[2]s PATH=/usr/local/bin:/usr/bin:/bin
ExecStart=/bin/sh %[5]s
TimeoutStartSec=3600
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
TemporaryFileSystem=%[6]s:ro
BindPaths=%[4]s
InaccessiblePaths=-/etc/hostrix
UMask=0027
`, j.ID, o.Username, o.UID, home, script, e.Paths.HomeBase)
	var when strings.Builder
	for _, c := range calendar {
		when.WriteString("OnCalendar=" + c + "\n")
	}
	f.timer = fmt.Sprintf(`# Managed by Hostrix. Do not edit.
[Unit]
Description=Schedule of Hostrix job %d of %s

[Timer]
%sAccuracySec=1s

[Install]
WantedBy=timers.target
`, j.ID, o.Username, when.String())
	return f, nil
}

func writeIfChanged(path, content string, mode os.FileMode) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && string(old) == content {
		return false, os.Chmod(path, mode)
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(content), mode); err != nil {
		return false, err
	}
	if err := os.Chmod(tmp, mode); err != nil { // the service runs with UMask=0077
		return false, err
	}
	return true, os.Rename(tmp, path)
}

// installedCron lists the job units that exist for a uid.
func (e *Env) installedCron(uid int64) []string {
	matches, _ := filepath.Glob(filepath.Join(e.Paths.SystemdDir, fmt.Sprintf("hostrix-cron-u%d-*.timer", uid)))
	var out []string
	for _, m := range matches {
		out = append(out, strings.TrimSuffix(filepath.Base(m), ".timer"))
	}
	return out
}

func (e *Env) removeCronUnit(ctx context.Context, unit string) error {
	if _, err := e.run(ctx, "systemctl", "disable", "--now", unit+".timer"); err != nil {
		return err
	}
	script := strings.TrimPrefix(unit, "hostrix-cron-") + ".sh"
	for _, p := range []string{filepath.Join(e.Paths.SystemdDir, unit+".timer"), filepath.Join(e.Paths.SystemdDir, unit+".service"), filepath.Join(e.Paths.CronDir, script)} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// removeAccountCron is part of account deletion; problems are reported as warnings.
func (e *Env) removeAccountCron(ctx context.Context, uid int64) []string {
	var warnings []string
	units := e.installedCron(uid)
	for _, u := range units {
		if err := e.removeCronUnit(ctx, u); err != nil {
			warnings = append(warnings, "scheduled job: "+err.Error())
		}
	}
	if len(units) > 0 {
		if _, err := e.run(ctx, "systemctl", "daemon-reload"); err != nil {
			warnings = append(warnings, "scheduled jobs: "+err.Error())
		}
	}
	return warnings
}

func cronSync(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.CronSyncArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	if len(a.Jobs) > maxCronJobs {
		return nil, fmt.Errorf("%w: too many scheduled jobs", validate.ErrInvalid)
	}
	wanted := map[string]cronFiles{}
	var order []string
	for _, j := range a.Jobs { // validate everything before touching anything
		f, err := e.renderCron(a.Owner, j)
		if err != nil {
			return nil, err
		}
		name := cronUnit(a.Owner.UID, j.ID)
		if _, dup := wanted[name]; dup {
			return nil, fmt.Errorf("%w: duplicate job id", validate.ErrInvalid)
		}
		wanted[name] = f
		order = append(order, name)
	}
	defer e.Locks.Lock(fmt.Sprintf("cron:%d", a.Owner.UID))()
	removed := false
	for _, unit := range e.installedCron(a.Owner.UID) {
		if _, keep := wanted[unit]; !keep {
			if err := e.removeCronUnit(ctx, unit); err != nil {
				return nil, err
			}
			removed = true
		}
	}
	if len(order) > 0 {
		if err := os.MkdirAll(e.Paths.CronDir, 0o755); err != nil {
			return nil, err
		}
		if err := os.Chmod(e.Paths.CronDir, 0o755); err != nil {
			return nil, err
		}
	}
	changed := map[string]bool{}
	for _, unit := range order {
		f := wanted[unit]
		script := filepath.Join(e.Paths.CronDir, strings.TrimPrefix(unit, "hostrix-cron-")+".sh")
		for _, w := range []struct {
			path, content string
			mode          os.FileMode
		}{
			{script, f.script, 0o640},
			{filepath.Join(e.Paths.SystemdDir, unit+".service"), f.service, 0o644},
			{filepath.Join(e.Paths.SystemdDir, unit+".timer"), f.timer, 0o644},
		} {
			c, err := writeIfChanged(w.path, w.content, w.mode)
			if err != nil {
				return nil, err
			}
			changed[unit] = changed[unit] || c
		}
		if err := e.Chown(script, 0, int(a.Owner.GID)); err != nil { // readable by the owner only
			return nil, err
		}
	}
	reload := removed
	for _, c := range changed {
		reload = reload || c
	}
	if reload {
		if _, err := e.run(ctx, "systemctl", "daemon-reload"); err != nil {
			return nil, err
		}
	}
	for _, unit := range order {
		if _, err := e.run(ctx, "systemctl", "enable", "--now", unit+".timer"); err != nil {
			return nil, err
		}
		if changed[unit] {
			if _, err := e.run(ctx, "systemctl", "restart", unit+".timer"); err != nil {
				return nil, err
			}
		}
	}
	return proto.ActionResult{}, nil
}
