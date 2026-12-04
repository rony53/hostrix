package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/svcspec"
	"github.com/hostrix/hostrix/internal/validate"
	"github.com/hostrix/hostrix/internal/webspec"
)

// ---- FTP (Pure-FTPd virtual users, PureDB) ----

// ftpSync replaces all FTP accounts of the owner. Entries of other accounts are never touched.
// Passwords are bcrypt hashes: pure-ftpd verifies them with crypt(3).
func ftpSync(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.FTPSyncArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	if len(a.Accounts) > 100 {
		return nil, fmt.Errorf("%w: too many FTP accounts", validate.ErrInvalid)
	}
	home := e.home(a.Owner.Username)
	var lines []string
	seen := map[string]bool{}
	for _, acc := range a.Accounts {
		if err := svcspec.FTPUsername(a.Owner.Username, acc.Username); err != nil {
			return nil, err
		}
		if seen[acc.Username] {
			return nil, fmt.Errorf("%w: duplicate FTP user %s", validate.ErrInvalid, acc.Username)
		}
		seen[acc.Username] = true
		if !webspec.ValidBcrypt(acc.Hash) {
			return nil, fmt.Errorf("%w: invalid password hash", validate.ErrInvalid)
		}
		sub, err := webspec.ValidateRelDir("home_subdir", acc.HomeSubdir)
		if err != nil {
			return nil, err
		}
		if err := validate.IntRange("quota_mb", int64(acc.QuotaMB), 0, 1<<20); err != nil {
			return nil, err
		}
		dir := filepath.Join(home, sub)
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			if err := e.mkdirOwned(home, sub, 0o755, int(a.Owner.UID), int(a.Owner.GID), false); err != nil {
				return nil, err
			}
		}
		if !insideHome(home, dir) {
			return nil, fmt.Errorf("%w: home_subdir must stay inside the home directory", validate.ErrInvalid)
		}
		uid, gid := strconv.FormatInt(a.Owner.UID, 10), strconv.FormatInt(a.Owner.GID, 10)
		quota := ""
		if acc.QuotaMB > 0 {
			quota = strconv.Itoa(acc.QuotaMB)
		}
		// login:hash:uid:gid:gecos:home:bw_dl:bw_ul:ratio_ul:ratio_dl:max_conn:quota_files:quota_mb:ip rules...
		lines = append(lines, strings.Join([]string{acc.Username, acc.Hash, uid, gid, "", dir + "/./", "", "", "", "", "5", "", quota, "", "", "", "", ""}, ":"))
	}

	defer e.Locks.Lock("ftp")()
	var keep []string
	if b, err := os.ReadFile(e.Paths.FTPPasswd); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Split(l, ":")
			if len(f) < 4 || l == "" {
				continue
			}
			if f[2] == strconv.FormatInt(a.Owner.UID, 10) { // this account's entries are replaced
				continue
			}
			keep = append(keep, l)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	tx := &txn.Tx{}
	content := strings.Join(append(keep, lines...), "\n")
	if content != "" {
		content += "\n"
	}
	if err := os.MkdirAll(filepath.Dir(e.Paths.FTPPasswd), 0o755); err != nil {
		return nil, err
	}
	if err := txn.WriteFileTx(tx, e.Paths.FTPPasswd, []byte(content), 0o600); err != nil {
		return nil, err
	}
	res, err := e.Run.Run(ctx, execx.Cmd{Bin: "pure-pw", Args: []string{"mkdb", e.Paths.FTPPDB, "-f", e.Paths.FTPPasswd}})
	if err == nil && res.Code != 0 {
		err = fmt.Errorf("pure-pw mkdb failed: %s", strings.TrimSpace(res.Stderr+res.Stdout))
	}
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return proto.ActionResult{}, nil
}

// removeAccountFTP drops all FTP entries of a uid (account deletion).
func (e *Env) removeAccountFTP(ctx context.Context, uid int64) []string {
	if _, err := os.Stat(e.Paths.FTPPasswd); err != nil {
		return nil
	}
	defer e.Locks.Lock("ftp")()
	b, err := os.ReadFile(e.Paths.FTPPasswd)
	if err != nil {
		return []string{"ftp: " + err.Error()}
	}
	var keep []string
	changed := false
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if l == "" || len(f) < 4 {
			continue
		}
		if f[2] == strconv.FormatInt(uid, 10) {
			changed = true
			continue
		}
		keep = append(keep, l)
	}
	if !changed {
		return nil
	}
	body := strings.Join(keep, "\n")
	if body != "" {
		body += "\n"
	}
	if err := txn.WriteFileAtomic(e.Paths.FTPPasswd, []byte(body), 0o600); err != nil {
		return []string{"ftp: " + err.Error()}
	}
	if res, err := e.Run.Run(ctx, execx.Cmd{Bin: "pure-pw", Args: []string{"mkdb", e.Paths.FTPPDB, "-f", e.Paths.FTPPasswd}}); err != nil || res.Code != 0 {
		return []string{"ftp: mkdb failed"}
	}
	return nil
}

// ---- SSH keys, SFTP chroot, jailed shell ----

const (
	sftpGroup  = "hostrix-sftp"
	shellGroup = "hostrix-shell"
)

func mountUnitName(user string) string {
	return fmt.Sprintf(`srv-hostrix\x2dsftp-%s-home.mount`, user)
}

func sshSync(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.SSHSyncArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	if a.Shell != "none" && a.Shell != "jailed" {
		return nil, fmt.Errorf("%w: shell must be none or jailed", validate.ErrInvalid)
	}
	if len(a.Keys) > 20 {
		return nil, fmt.Errorf("%w: at most 20 keys", validate.ErrInvalid)
	}
	var keyLines []string
	seen := map[string]bool{}
	for _, k := range a.Keys {
		pk, err := svcspec.ParseKey(k)
		if err != nil {
			return nil, err
		}
		if !seen[pk.Fingerprint] {
			seen[pk.Fingerprint] = true
			keyLines = append(keyLines, "no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-user-rc "+pk.Line)
		}
	}
	user := a.Owner.Username
	defer e.Locks.Lock("ssh:" + user)()

	if len(keyLines) == 0 { // nothing can log in: remove everything
		warnings := e.removeAccountSSH(ctx, user)
		return proto.ActionResult{Warnings: warnings}, nil
	}
	if err := os.MkdirAll(e.Paths.SSHKeysDir, 0o755); err != nil {
		return nil, err
	}
	_ = os.Chmod(e.Paths.SSHKeysDir, 0o755)
	// keys live in a root-owned file the tenant cannot edit: only the panel decides who may log in
	if err := txn.WriteFileAtomic(filepath.Join(e.Paths.SSHKeysDir, user), []byte(strings.Join(keyLines, "\n")+"\n"), 0o644); err != nil {
		return nil, err
	}

	// SFTP chroot: root-owned jail directory with the home bind-mounted inside
	jail := filepath.Join(e.Paths.SFTPRoot, user)
	for _, d := range []string{e.Paths.SFTPRoot, jail, filepath.Join(jail, "home")} {
		if err := ensureDir(d, 0o755); err != nil {
			return nil, err
		}
	}
	unit := mountUnitName(user)
	unitBody := fmt.Sprintf("# Managed by Hostrix\n[Unit]\nDescription=SFTP jail for %s\n\n[Mount]\nWhat=%s\nWhere=%s\nType=none\nOptions=bind\n\n[Install]\nWantedBy=multi-user.target\n",
		user, e.home(user), filepath.Join(jail, "home"))
	if err := txn.WriteFileAtomic(filepath.Join(e.Paths.SystemdDir, unit), []byte(unitBody), 0o644); err != nil {
		return nil, err
	}
	if _, err := e.run(ctx, "systemctl", "daemon-reload"); err != nil {
		return nil, err
	}
	if _, err := e.run(ctx, "systemctl", "enable", "--now", unit); err != nil {
		return nil, err
	}

	if _, err := e.run(ctx, "usermod", "-aG", sftpGroup, user); err != nil {
		return nil, err
	}
	if a.Shell == "jailed" {
		if _, err := e.run(ctx, "usermod", "-aG", shellGroup, user); err != nil {
			return nil, err
		}
	} else if res, err := e.Run.Run(ctx, cmd("gpasswd", "-d", user, shellGroup)); err != nil || (res.Code != 0 && res.Code != 3) {
		return nil, fmt.Errorf("could not remove %s from %s: %v %s", user, shellGroup, fmt.Sprint(err), res.Stderr)
	}
	return proto.ActionResult{}, nil
}

// removeAccountSSH revokes keys, groups and the SFTP jail of an account.
func (e *Env) removeAccountSSH(ctx context.Context, user string) []string {
	var warnings []string
	_ = os.Remove(filepath.Join(e.Paths.SSHKeysDir, user))
	unit := mountUnitName(user)
	unitPath := filepath.Join(e.Paths.SystemdDir, unit)
	if _, err := os.Stat(unitPath); err == nil {
		if res, err := e.Run.Run(ctx, cmd("systemctl", "disable", "--now", unit)); err != nil || res.Code != 0 {
			warnings = append(warnings, "sftp jail unmount failed (files are still protected; retry after sessions end)")
		}
		_ = os.Remove(unitPath)
		_, _ = e.Run.Run(ctx, cmd("systemctl", "daemon-reload"))
	}
	if st, err := os.Stat(filepath.Join(e.Paths.SFTPRoot, user, "home")); err == nil && st.IsDir() {
		_ = os.Remove(filepath.Join(e.Paths.SFTPRoot, user, "home")) // only succeeds when unmounted and empty
		_ = os.Remove(filepath.Join(e.Paths.SFTPRoot, user))
	}
	for _, g := range []string{sftpGroup, shellGroup} {
		_, _ = e.Run.Run(ctx, cmd("gpasswd", "-d", user, g)) // exit 3 = not a member
	}
	return warnings
}
