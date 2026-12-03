package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

const (
	minUID = 10000
	maxUID = 59999
	shell  = "/usr/sbin/nologin"
)

// accountDirs are created inside every home. Web-server access (ACLs) is added in Phase 3
// together with the first vhost; until then the home is 0700 and unreadable by nginx.
var accountDirs = []string{"domains", "logs", "tmp", "mail"}

type pwEntry struct {
	Name string
	UID  int64
	GID  int64
	Home string
}

// lookup returns the passwd entry for a name or numeric uid, or nil if it does not exist.
func (e *Env) lookup(ctx context.Context, key string) (*pwEntry, error) {
	res, err := e.Run.Run(ctx, cmd("getent", "passwd", key))
	if err != nil {
		return nil, err
	}
	if res.Code == 2 {
		return nil, nil
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("getent failed (exit %d)", res.Code)
	}
	f := strings.Split(strings.TrimSpace(res.Stdout), ":")
	if len(f) < 7 {
		return nil, fmt.Errorf("unexpected getent output")
	}
	uid, _ := strconv.ParseInt(f[2], 10, 64)
	gid, _ := strconv.ParseInt(f[3], 10, 64)
	return &pwEntry{Name: f[0], UID: uid, GID: gid, Home: f[5]}, nil
}

func validateLimits(l proto.Limits) error {
	for _, c := range []struct {
		f  string
		v  int64
		hi int64
	}{
		{"disk_mb", l.DiskMB, 1 << 30}, {"inodes", l.Inodes, 1 << 40}, {"cpu_percent", l.CPUPercent, 6400},
		{"memory_mb", l.MemoryMB, 1 << 22}, {"max_processes", l.MaxProcesses, 1 << 20},
	} {
		if err := validate.IntRange(c.f, c.v, 0, c.hi); err != nil {
			return err
		}
	}
	if l.IOWeight != 0 {
		return validate.IntRange("io_weight", l.IOWeight, 1, 10000)
	}
	return nil
}

func (e *Env) home(name string) string { return filepath.Join(e.Paths.HomeBase, name) }

func checkIdentity(name string, uid int64) error {
	if err := validate.Username(name); err != nil {
		return err
	}
	return validate.IntRange("uid", uid, minUID, maxUID)
}

func accountCreate(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.AccountCreateArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := checkIdentity(a.Username, a.UID); err != nil {
		return nil, err
	}
	if a.GID != a.UID {
		return nil, fmt.Errorf("%w: gid must equal uid (user-private group)", validate.ErrInvalid)
	}
	if err := validateLimits(a.Limits); err != nil {
		return nil, err
	}
	defer e.Locks.Lock("account:" + a.Username)()

	home := e.home(a.Username)
	tx := &txn.Tx{}
	fail := func(err error) (any, error) {
		if rb := tx.Rollback(); rb != nil {
			return nil, fmt.Errorf("%w (rollback also failed: %v)", err, rb)
		}
		return nil, err
	}

	existing, err := e.lookup(ctx, a.Username)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		// Idempotent re-run is allowed only for the identical account.
		if existing.UID != a.UID || existing.Home != home {
			return nil, perr(proto.CodeConflict, "system user %q already exists with different uid/home", a.Username)
		}
	} else {
		if other, err := e.lookup(ctx, strconv.FormatInt(a.UID, 10)); err != nil {
			return nil, err
		} else if other != nil {
			return nil, perr(proto.CodeConflict, "uid %d is already in use", a.UID)
		}
		uid, gid := strconv.FormatInt(a.UID, 10), strconv.FormatInt(a.GID, 10)
		if _, err := e.run(ctx, "groupadd", "--gid", gid, a.Username); err != nil {
			return nil, err
		}
		tx.OnRollback(func() error { _, err := e.run(ctx, "groupdel", a.Username); return err })
		if _, err := e.run(ctx, "useradd", "--uid", uid, "--gid", gid, "--home-dir", home, "--create-home",
			"--shell", shell, a.Username); err != nil {
			return fail(err)
		}
		tx.OnRollback(func() error { _, err := e.run(ctx, "userdel", "--remove", a.Username); return err })
	}

	if err := os.MkdirAll(home, 0o700); err != nil {
		return fail(err)
	}
	if err := os.Chmod(home, 0o700); err != nil {
		return fail(err)
	}
	if err := e.Chown(home, int(a.UID), int(a.GID)); err != nil {
		return fail(err)
	}
	for _, d := range accountDirs {
		p := filepath.Join(home, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			return fail(err)
		}
		if err := e.Chown(p, int(a.UID), int(a.GID)); err != nil {
			return fail(err)
		}
	}
	warnings, err := e.applyLimits(ctx, tx, a.Username, a.UID, a.Limits)
	if err != nil {
		return fail(err)
	}
	return proto.ActionResult{Warnings: warnings}, nil
}

func renderSlice(l proto.Limits) []byte {
	var b strings.Builder
	b.WriteString("# Managed by Hostrix - changes are overwritten\n[Slice]\n")
	if l.CPUPercent > 0 {
		fmt.Fprintf(&b, "CPUQuota=%d%%\n", l.CPUPercent)
	}
	if l.MemoryMB > 0 {
		fmt.Fprintf(&b, "MemoryMax=%dM\n", l.MemoryMB)
	}
	if l.MaxProcesses > 0 {
		fmt.Fprintf(&b, "TasksMax=%d\n", l.MaxProcesses)
	}
	if l.IOWeight > 0 {
		fmt.Fprintf(&b, "IOWeight=%d\n", l.IOWeight)
	}
	return []byte(b.String())
}

func (e *Env) sliceDir(uid int64) string {
	return filepath.Join(e.Paths.SystemdDir, fmt.Sprintf("user-%d.slice.d", uid))
}

// applyLimits writes the cgroup drop-in, reloads systemd and sets disk quota. Quota is
// best-effort: if the filesystem has no quota support a warning is returned, not an error.
func (e *Env) applyLimits(ctx context.Context, tx *txn.Tx, name string, uid int64, l proto.Limits) ([]string, error) {
	dir := e.sliceDir(uid)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := txn.WriteFileTx(tx, filepath.Join(dir, "50-hostrix.conf"), renderSlice(l), 0o644); err != nil {
		return nil, err
	}
	tx.OnRollback(func() error { _, err := e.run(ctx, "systemctl", "daemon-reload"); return err })
	if _, err := e.run(ctx, "systemctl", "daemon-reload"); err != nil {
		return nil, err
	}
	var warnings []string
	blocks := strconv.FormatInt(l.DiskMB*1024, 10) // 1 KiB blocks
	inodes := strconv.FormatInt(l.Inodes, 10)
	res, err := e.Run.Run(ctx, cmd("setquota", "-u", name, blocks, blocks, inodes, inodes, "-a"))
	if err != nil {
		warnings = append(warnings, "disk quota not applied: "+err.Error())
	} else if res.Code != 0 {
		warnings = append(warnings, "disk quota not applied (is quota enabled on the filesystem?): "+strings.TrimSpace(res.Stderr))
	}
	return warnings, nil
}

func accountLimits(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.AccountLimitsArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := checkIdentity(a.Username, a.UID); err != nil {
		return nil, err
	}
	if err := validateLimits(a.Limits); err != nil {
		return nil, err
	}
	defer e.Locks.Lock("account:" + a.Username)()
	if _, err := e.requireAccount(ctx, a.Username, a.UID); err != nil {
		return nil, err
	}
	tx := &txn.Tx{}
	warnings, err := e.applyLimits(ctx, tx, a.Username, a.UID, a.Limits)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return proto.ActionResult{Warnings: warnings}, nil
}

// requireAccount makes sure the named user exists, is a managed account (uid range, home
// location) and matches the expected uid: the guard that keeps the agent from touching
// system users such as root or www-data.
func (e *Env) requireAccount(ctx context.Context, name string, uid int64) (*pwEntry, error) {
	p, err := e.lookup(ctx, name)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, perr(proto.CodeNotFound, "account %q does not exist", name)
	}
	if p.UID != uid || p.UID < minUID || p.UID > maxUID || p.Home != e.home(name) {
		return nil, perr(proto.CodeForbidden, "%q is not a Hostrix-managed account", name)
	}
	return p, nil
}

func (e *Env) killProcesses(ctx context.Context, uid int64) error {
	res, err := e.Run.Run(ctx, cmd("pkill", "-KILL", "-U", strconv.FormatInt(uid, 10)))
	if err != nil {
		return err
	}
	if res.Code > 1 { // 1 = no process matched
		return fmt.Errorf("pkill failed (exit %d): %s", res.Code, strings.TrimSpace(res.Stderr))
	}
	return nil
}

func accountSuspend(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.AccountRefArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := checkIdentity(a.Username, a.UID); err != nil {
		return nil, err
	}
	defer e.Locks.Lock("account:" + a.Username)()
	if _, err := e.requireAccount(ctx, a.Username, a.UID); err != nil {
		return nil, err
	}
	// Expiry (not password lock): hosting accounts have no password, and `usermod --unlock` refuses
	// to touch password-less accounts. An expired account is also rejected by PAM for key-based SSH.
	if _, err := e.run(ctx, "usermod", "--expiredate", "1", a.Username); err != nil {
		return nil, err
	}
	if err := e.killProcesses(ctx, a.UID); err != nil {
		return nil, err
	}
	return proto.ActionResult{}, nil
}

func accountUnsuspend(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.AccountRefArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := checkIdentity(a.Username, a.UID); err != nil {
		return nil, err
	}
	defer e.Locks.Lock("account:" + a.Username)()
	if _, err := e.requireAccount(ctx, a.Username, a.UID); err != nil {
		return nil, err
	}
	if _, err := e.run(ctx, "usermod", "--expiredate", "", a.Username); err != nil {
		return nil, err
	}
	return proto.ActionResult{}, nil
}

func accountDelete(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.AccountDeleteArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := checkIdentity(a.Username, a.UID); err != nil {
		return nil, err
	}
	defer e.Locks.Lock("account:" + a.Username)()
	var warnings []string

	p, err := e.lookup(ctx, a.Username)
	if err != nil {
		return nil, err
	}
	if p == nil { // already deleted; still clean up any leftover web/ftp/ssh config (idempotent)
		warnings = append(warnings, e.removeAccountWeb(ctx, a.UID)...)
		warnings = append(warnings, e.removeAccountFTP(ctx, a.UID)...)
		warnings = append(warnings, e.removeAccountMail(ctx, a.UID)...)
		warnings = append(warnings, e.removeAccountSSH(ctx, a.Username)...)
		warnings = append(warnings, e.removeAccountCron(ctx, a.UID)...)
		warnings = append(warnings, e.removeAccountApps(ctx, a.UID)...)
		warnings = append(warnings, e.removeAccountGit(a.UID)...)
	}
	if p != nil {
		if _, err := e.requireAccount(ctx, a.Username, a.UID); err != nil {
			return nil, err
		}
		if err := e.killProcesses(ctx, a.UID); err != nil {
			return nil, err
		}
		warnings = append(warnings, e.removeAccountWeb(ctx, a.UID)...)
		warnings = append(warnings, e.removeAccountFTP(ctx, a.UID)...)
		warnings = append(warnings, e.removeAccountMail(ctx, a.UID)...)
		warnings = append(warnings, e.removeAccountSSH(ctx, a.Username)...)
		warnings = append(warnings, e.removeAccountCron(ctx, a.UID)...)
		warnings = append(warnings, e.removeAccountApps(ctx, a.UID)...)
		warnings = append(warnings, e.removeAccountGit(a.UID)...)
		args := []string{"--remove", a.Username}
		if a.KeepHome {
			args = []string{a.Username}
		}
		res, err := e.Run.Run(ctx, cmd("userdel", args...))
		if err != nil {
			return nil, err
		}
		switch res.Code {
		case 0:
		case 12: // home directory could not be removed
			warnings = append(warnings, "home directory could not be fully removed: "+strings.TrimSpace(res.Stderr))
		default:
			return nil, fmt.Errorf("userdel failed (exit %d): %s", res.Code, strings.TrimSpace(res.Stderr))
		}
		// quota entries disappear with the uid; clear explicitly, ignore failures
		_, _ = e.Run.Run(ctx, cmd("setquota", "-u", a.Username, "0", "0", "0", "0", "-a"))
	}
	if err := os.RemoveAll(e.sliceDir(a.UID)); err != nil {
		return nil, err
	}
	if _, err := e.run(ctx, "systemctl", "daemon-reload"); err != nil {
		warnings = append(warnings, "daemon-reload failed: "+err.Error())
	}
	return proto.ActionResult{Warnings: warnings}, nil
}
