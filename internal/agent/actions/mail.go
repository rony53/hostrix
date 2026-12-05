package actions

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"

	_ "modernc.org/sqlite"

	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/mailspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
	"github.com/hostrix/hostrix/internal/webspec"
)

// ---- E-mail (Postfix, Dovecot, Rspamd) ----
//
// Postfix and Dovecot never read panel.db. They read a small projection database that only the
// agent writes; Rspamd reads the DKIM keys from a directory next to it.

const (
	mailGroup  = "postfix"      // group of the projection database: postfix's own (it drops others); dovecot joins it
	rspamdUser = "_rspamd"      // may read the DKIM keys

	maxMailDomains = 500
	maxMailboxes   = 5000
)

const mailSchema = `
CREATE TABLE IF NOT EXISTS domains (
	name TEXT PRIMARY KEY, owner_uid INTEGER NOT NULL, selector TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mailboxes (
	address TEXT PRIMARY KEY, domain TEXT NOT NULL, owner_uid INTEGER NOT NULL,
	uid INTEGER NOT NULL, gid INTEGER NOT NULL, home TEXT NOT NULL,
	password TEXT NOT NULL, quota_rule TEXT NOT NULL, login INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS webmail_logins (
	address TEXT PRIMARY KEY, password TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS aliases (
	address TEXT NOT NULL, destination TEXT NOT NULL, owner_uid INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS aliases_address ON aliases(address);
CREATE TABLE IF NOT EXISTS restricted (
	address TEXT PRIMARY KEY, owner_uid INTEGER NOT NULL);`

// ownerDeletes empty an account's rows of the projection.
var ownerDeletes = []string{`DELETE FROM mailboxes WHERE owner_uid=?`, `DELETE FROM domains WHERE owner_uid=?`,
	`DELETE FROM aliases WHERE owner_uid=?`, `DELETE FROM restricted WHERE owner_uid=?`}

func dkimFile(domain, selector string) string { return domain + "." + selector + ".key" }

func validateMail(a *proto.MailSyncArgs) error {
	if len(a.Domains) > maxMailDomains {
		return fmt.Errorf("%w: too many mail domains", validate.ErrInvalid)
	}
	checkDomain := func(s string) error {
		n, err := validate.Domain(s)
		if err != nil {
			return err
		}
		if n != s {
			return fmt.Errorf("%w: domain must be lowercase without a trailing dot", validate.ErrInvalid)
		}
		return nil
	}
	total := 0
	domains := map[string]bool{}
	for _, d := range a.Domains {
		if err := checkDomain(d.Name); err != nil {
			return err
		}
		if domains[d.Name] {
			return fmt.Errorf("%w: duplicate mail domain %s", validate.ErrInvalid, d.Name)
		}
		domains[d.Name] = true
		if d.Selector != mailspec.Selector {
			return fmt.Errorf("%w: unknown DKIM selector", validate.ErrInvalid)
		}
		if _, err := mailspec.DKIMRecord([]byte(d.Key)); err != nil {
			return err
		}
		boxes := map[string]bool{}
		for _, b := range d.Mailboxes {
			if err := mailspec.LocalPart(b.Local); err != nil {
				return err
			}
			if boxes[b.Local] {
				return fmt.Errorf("%w: duplicate mailbox %s", validate.ErrInvalid, b.Local)
			}
			boxes[b.Local] = true
			if !webspec.ValidBcrypt(b.Hash) {
				return fmt.Errorf("%w: invalid password hash", validate.ErrInvalid)
			}
			if err := validate.IntRange("quota_mb", int64(b.QuotaMB), 0, 1<<20); err != nil {
				return err
			}
			total++
		}
		if err := mailspec.ValidateFeatures(&d); err != nil {
			return err
		}
	}
	if total > maxMailboxes {
		return fmt.Errorf("%w: too many mailboxes", validate.ErrInvalid)
	}
	for _, p := range a.Purge {
		if err := checkDomain(p.Domain); err != nil {
			return err
		}
		if err := mailspec.LocalPart(p.Local); err != nil {
			return err
		}
	}
	return nil
}

// openMailDB opens the projection. It deliberately uses a rollback journal: with WAL the readers
// would need write access to the directory.
func openMailDB(p string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(p)+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(DELETE)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(mailSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("mail database: %w", err)
	}
	return db, nil
}

// InitMailDB creates the empty projection so that postfix and dovecot can start (installer).
func InitMailDB(path string) error {
	db, err := openMailDB(path)
	if err != nil {
		return err
	}
	return db.Close()
}

// ownedLogins maps each mailbox of an account to what its sign-in depends on.
func ownedLogins(ctx context.Context, tx *sql.Tx, uid int64) (map[string]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT address, login || password FROM mailboxes WHERE owner_uid=?`, uid)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var a, v string
		if err := rows.Scan(&a, &v); err != nil {
			return nil, err
		}
		out[a] = v
	}
	return out, rows.Err()
}

// endWebmailLogins drops the temporary webmail passwords of mailboxes that were added, removed,
// suspended or given a new password.
func endWebmailLogins(ctx context.Context, tx *sql.Tx, before, after map[string]string) error {
	changed := map[string]bool{}
	for a, v := range before {
		changed[a] = after[a] != v
	}
	for a, v := range after {
		changed[a] = before[a] != v
	}
	for a, c := range changed {
		if !c {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM webmail_logins WHERE address=?`, a); err != nil {
			return err
		}
	}
	return nil
}

// ownedDKIM returns the key files of the domains an account currently has.
func ownedDKIM(ctx context.Context, tx *sql.Tx, uid int64) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name,selector FROM domains WHERE owner_uid=?`, uid)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var n, s string
		if err := rows.Scan(&n, &s); err != nil {
			return nil, err
		}
		out = append(out, dkimFile(n, s))
	}
	return out, rows.Err()
}

func mailSync(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.MailSyncArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	if err := validateMail(&a); err != nil {
		return nil, err
	}
	readers, err := e.lookup(ctx, mailGroup)
	if err != nil {
		return nil, err
	}
	signer, err := e.lookup(ctx, rspamdUser)
	if err != nil {
		return nil, err
	}
	if readers == nil || signer == nil {
		return nil, perr(proto.CodeConflict, "the mail server is not installed on this system")
	}

	features := e.mailFeatures()
	if !features {
		for i := range a.Domains {
			if usesFeatures(&a.Domains[i]) {
				return nil, perr(proto.CodeConflict, "update the mail server first (an administrator can do it on the E-mail page)")
			}
		}
	}

	defer e.Locks.Lock("mail")()
	db, err := openMailDB(e.Paths.MailDB)
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit

	old, err := ownedDKIM(ctx, tx, a.Owner.UID)
	if err != nil {
		return nil, err
	}
	before, err := ownedLogins(ctx, tx, a.Owner.UID)
	if err != nil {
		return nil, err
	}
	oldDomains, err := ownedDomains(ctx, tx, a.Owner.UID)
	if err != nil {
		return nil, err
	}
	for _, q := range ownerDeletes {
		if _, err := tx.ExecContext(ctx, q, a.Owner.UID); err != nil {
			return nil, err
		}
	}
	home := e.home(a.Owner.Username)
	keep := map[string]bool{}
	for _, d := range a.Domains {
		var other int64
		err := tx.QueryRowContext(ctx, `SELECT owner_uid FROM domains WHERE name=?`, d.Name).Scan(&other)
		if err == nil {
			return nil, perr(proto.CodeConflict, "mail for %s belongs to another account", d.Name)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO domains(name,owner_uid,selector) VALUES (?,?,?)`, d.Name, a.Owner.UID, d.Selector); err != nil {
			return nil, err
		}
		keep[dkimFile(d.Name, d.Selector)] = true
		for _, b := range d.Mailboxes {
			quota := "*:storage=0" // 0 = no mailbox limit (the account's disk quota still applies)
			if b.QuotaMB > 0 {
				quota = "*:storage=" + strconv.Itoa(b.QuotaMB) + "M"
			}
			login := 0
			if b.Login {
				login = 1
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO mailboxes(address,domain,owner_uid,uid,gid,home,password,quota_rule,login) VALUES (?,?,?,?,?,?,?,?,?)`,
				b.Local+"@"+d.Name, d.Name, a.Owner.UID, a.Owner.UID, a.Owner.GID, filepath.Join(home, "mail", d.Name, b.Local),
				"{BLF-CRYPT}"+b.Hash, quota, login); err != nil {
				return nil, err
			}
		}
		if err := writeAliases(ctx, tx, a.Owner.UID, &d); err != nil {
			return nil, err
		}
	}

	after, err := ownedLogins(ctx, tx, a.Owner.UID)
	if err != nil {
		return nil, err
	}
	if err := endWebmailLogins(ctx, tx, before, after); err != nil {
		return nil, err
	}

	files := &txn.Tx{}
	fail := func(err error) (any, error) {
		_ = files.Rollback()
		return nil, err
	}
	for _, d := range a.Domains {
		p := filepath.Join(e.Paths.DKIMDir, dkimFile(d.Name, d.Selector))
		if err := txn.WriteFileTx(files, p, []byte(d.Key), 0o640); err != nil {
			return fail(err)
		}
		if err := e.Chown(p, 0, int(signer.GID)); err != nil {
			return fail(err)
		}
	}
	if features {
		closed, err := closedLists(ctx, tx)
		if err != nil {
			return fail(err)
		}
		if err := e.writeFeatureFiles(ctx, files, a.Owner, a.Domains, oldDomains, closed); err != nil {
			return fail(err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fail(err)
	}
	// the database must stay readable for postfix and dovecot (the agent runs with a strict umask)
	if err := os.Chmod(e.Paths.MailDB, 0o640); err != nil {
		return fail(err)
	}
	if err := e.Chown(e.Paths.MailDB, 0, int(readers.GID)); err != nil {
		return fail(err)
	}

	var warnings []string
	for _, f := range old {
		if !keep[f] {
			if err := os.Remove(filepath.Join(e.Paths.DKIMDir, f)); err != nil && !os.IsNotExist(err) {
				warnings = append(warnings, "old DKIM key not removed: "+err.Error())
			}
		}
	}
	if features {
		for _, n := range oldDomains {
			if !slices.ContainsFunc(a.Domains, func(d proto.MailDomain) bool { return d.Name == n }) {
				if err := e.removeFeatureDirs([]string{n}); err != nil {
					warnings = append(warnings, "old mail settings not removed: "+err.Error())
				}
			}
		}
	}
	if err := purgeMail(home, &a); err != nil {
		warnings = append(warnings, "stored mail not fully removed: "+err.Error())
	}
	return proto.ActionResult{Warnings: warnings}, nil
}

// purgeMail deletes the stored mail of removed mailboxes. os.Root keeps every step inside the
// home, whatever links the tenant has put there.
func purgeMail(home string, a *proto.MailSyncArgs) error {
	if len(a.Purge) == 0 {
		return nil
	}
	live := map[proto.MailRef]bool{}
	for _, d := range a.Domains {
		for _, b := range d.Mailboxes {
			live[proto.MailRef{Domain: d.Name, Local: b.Local}] = true
		}
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for _, p := range a.Purge {
		if live[p] {
			continue
		}
		if err := root.RemoveAll(path.Join("mail", p.Domain, p.Local)); err != nil {
			return err
		}
	}
	return nil
}

// removeAccountMail drops an account's mail domains, mailboxes and keys (account deletion).
func (e *Env) removeAccountMail(ctx context.Context, uid int64) []string {
	if _, err := os.Stat(e.Paths.MailDB); err != nil {
		return nil
	}
	defer e.Locks.Lock("mail")()
	db, err := openMailDB(e.Paths.MailDB)
	if err != nil {
		return []string{"mail: " + err.Error()}
	}
	defer func() { _ = db.Close() }()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return []string{"mail: " + err.Error()}
	}
	defer func() { _ = tx.Rollback() }()
	keys, err := ownedDKIM(ctx, tx, uid)
	if err != nil {
		return []string{"mail: " + err.Error()}
	}
	boxes, err := ownedLogins(ctx, tx, uid)
	if err != nil {
		return []string{"mail: " + err.Error()}
	}
	if err := endWebmailLogins(ctx, tx, boxes, nil); err != nil {
		return []string{"mail: " + err.Error()}
	}
	domains, err := ownedDomains(ctx, tx, uid)
	if err != nil {
		return []string{"mail: " + err.Error()}
	}
	for _, q := range ownerDeletes {
		if _, err := tx.ExecContext(ctx, q, uid); err != nil {
			return []string{"mail: " + err.Error()}
		}
	}
	if err := tx.Commit(); err != nil {
		return []string{"mail: " + err.Error()}
	}
	var warnings []string
	if e.mailFeatures() {
		if err := e.removeFeatureDirs(domains); err != nil {
			warnings = append(warnings, "mail: "+err.Error())
		}
	}
	for _, f := range keys {
		if err := os.Remove(filepath.Join(e.Paths.DKIMDir, f)); err != nil && !os.IsNotExist(err) {
			warnings = append(warnings, "mail: "+err.Error())
		}
	}
	return warnings
}
