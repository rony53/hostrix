package actions

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/autoreply"
	"github.com/hostrix/hostrix/internal/mailspec"
	"github.com/hostrix/hostrix/internal/proto"
)

// ---- forwarders, mailing lists, automatic replies and spam filters ----

// MailFeaturesVersion marks a mail server configured for them. Raise it when the setup changes.
const MailFeaturesVersion = "1"

const mailFeaturesVersion = MailFeaturesVersion

// ReplyUser runs the automatic-reply program.
const ReplyUser = "hostrix-reply"

const replyUser = ReplyUser

func (e *Env) mailFeatures() bool {
	b, err := os.ReadFile(e.Paths.MailFeatures)
	return err == nil && strings.TrimSpace(string(b)) == mailFeaturesVersion
}

func usesFeatures(d *proto.MailDomain) bool {
	return len(d.Forwarders) > 0 || len(d.Lists) > 0 || len(d.Replies) > 0 || mailspec.SieveScript(d.Spam) != ""
}

func writeAliases(ctx context.Context, tx *sql.Tx, uid int64, d *proto.MailDomain) error {
	aliases := mailspec.Aliases(d)
	addresses := make([]string, 0, len(aliases))
	for a := range aliases {
		addresses = append(addresses, a)
	}
	slices.Sort(addresses)
	for _, a := range addresses {
		for _, to := range aliases[a] {
			if _, err := tx.ExecContext(ctx, `INSERT INTO aliases(address,destination,owner_uid) VALUES (?,?,?)`, a, to, uid); err != nil {
				return err
			}
		}
	}
	for _, l := range d.Lists {
		if l.Restricted {
			if _, err := tx.ExecContext(ctx, `INSERT INTO restricted(address,owner_uid) VALUES (?,?)`, l.Local+"@"+d.Name, uid); err != nil {
				return err
			}
		}
	}
	return nil
}

// closedLists returns every mailing list that only signed-in senders may write to.
func closedLists(ctx context.Context, tx *sql.Tx) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT address FROM restricted ORDER BY address`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ownedDomains returns the mail domains an account currently has.
func ownedDomains(ctx context.Context, tx *sql.Tx, uid int64) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM domains WHERE owner_uid=?`, uid)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// groupDir makes a folder that root writes and one group reads.
func (e *Env) groupDir(path string, mode os.FileMode, gid int64) error {
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	if err := os.Chmod(path, mode); err != nil { // the agent runs with a strict umask
		return err
	}
	return e.Chown(path, 0, int(gid))
}

// writeFeatureFiles brings the reply and filter files of the account's domains up to date. old are
// the domains it had before.
func (e *Env) writeFeatureFiles(ctx context.Context, files *txn.Tx, owner proto.Owner, domains []proto.MailDomain, old, closed []string) error {
	reply, err := e.lookup(ctx, replyUser)
	if err != nil {
		return err
	}
	if reply == nil {
		return perr(proto.CodeConflict, "the user %s is missing: update the mail server again", replyUser)
	}
	want := map[string]bool{}
	put := func(path string, data []byte, gid int64) error {
		want[path] = true
		if err := txn.WriteFileTx(files, path, data, 0o640); err != nil {
			return err
		}
		if err := os.Chmod(path, 0o640); err != nil { //nolint:gosec // G302: read by one group
			return err
		}
		return e.Chown(path, 0, int(gid))
	}
	// the closed lists of every account: an automatic reply must not be a way to write to them
	if err := e.groupDir(e.Paths.ReplyDir, 0o750, reply.GID); err != nil {
		return err
	}
	list, err := json.Marshal(closed)
	if err != nil {
		return err
	}
	if err := put(filepath.Join(e.Paths.ReplyDir, autoreply.RestrictedFile), list, reply.GID); err != nil {
		return err
	}
	var scripts []string
	names := slices.Clone(old)
	for i := range domains {
		d := &domains[i]
		names = append(names, d.Name)
		byLocal := map[string][]proto.MailReply{}
		for _, r := range d.Replies {
			byLocal[r.Local] = append(byLocal[r.Local], r)
		}
		if len(byLocal) > 0 {
			dir := filepath.Join(e.Paths.ReplyDir, d.Name)
			if err := e.groupDir(dir, 0o750, reply.GID); err != nil {
				return err
			}
			for local, rs := range byLocal {
				b, err := json.Marshal(rs)
				if err != nil {
					return err
				}
				if err := put(filepath.Join(dir, local+".json"), b, reply.GID); err != nil {
					return err
				}
			}
		}
		if script := mailspec.SieveScript(d.Spam); script != "" && len(d.Mailboxes) > 0 {
			dir := filepath.Join(e.Paths.SieveDir, d.Name)
			if err := e.groupDir(e.Paths.SieveDir, 0o755, 0); err != nil {
				return err
			}
			if err := e.groupDir(dir, 0o755, 0); err != nil {
				return err
			}
			for _, b := range d.Mailboxes {
				p := filepath.Join(dir, b.Local+".sieve")
				if err := put(p, []byte(script), owner.GID); err != nil { // only this account's mail processes read it
					return err
				}
				scripts = append(scripts, p)
			}
		}
	}
	// compiled as root: dovecot's delivery processes cannot write there
	for _, p := range scripts {
		c := cmd("sievec", p)
		c.Timeout = time.Minute
		res, err := e.Run.Run(ctx, c)
		if err != nil {
			return err
		}
		if res.Code != 0 {
			return perr(proto.CodeInvalid, "the spam filter could not be compiled: %s", clip(strings.TrimSpace(res.Stderr), 400))
		}
		compiled := strings.TrimSuffix(p, ".sieve") + ".svbin"
		want[compiled] = true
		if err := os.Chmod(compiled, 0o640); err == nil { //nolint:gosec // G302: the account's mail processes read it
			if err := e.Chown(compiled, 0, int(owner.GID)); err != nil {
				return err
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for _, base := range []string{e.Paths.ReplyDir, e.Paths.SieveDir} {
		for _, n := range names {
			entries, err := os.ReadDir(filepath.Join(base, n))
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			for _, f := range entries {
				if p := filepath.Join(base, n, f.Name()); !want[p] {
					if err := txn.RemoveFileTx(files, p); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// removeFeatureDirs deletes the reply and filter files of domains that are gone.
func (e *Env) removeFeatureDirs(domains []string) error {
	var errs []error
	for _, base := range []string{e.Paths.ReplyDir, e.Paths.SieveDir} {
		for _, n := range domains {
			errs = append(errs, os.RemoveAll(filepath.Join(base, n)))
		}
	}
	return errors.Join(errs...)
}
