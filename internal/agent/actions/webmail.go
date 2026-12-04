package actions

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/proto"
)

// ---- Roundcube one-click sign-in ----

const (
	webmailTokenTTL = 60 * time.Second
	webmailLoginTTL = 8 * time.Hour
)

type webmailToken struct {
	User string `json:"user"`
	Pass string `json:"pass"`
	Exp  int64  `json:"exp"`
}

// webmailLogin gives the owner of a mailbox a temporary password for it, which Dovecot accepts
// from this machine only, and a single-use token that hands that password to webmail. The
// mailbox's own password is neither read nor changed.
func webmailLogin(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.WebmailLoginArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	if actorFrom(ctx).Username != a.Owner.Username {
		return nil, perr(proto.CodeForbidden, "only the account that owns the mailbox can open it")
	}
	web, err := e.lookup(ctx, e.Paths.WebmailUser)
	if err != nil {
		return nil, err
	}
	sso := filepath.Join(e.Paths.WebmailDir, "sso")
	if st, serr := os.Stat(sso); web == nil || serr != nil || !st.IsDir() {
		return nil, perr(proto.CodeNotFound, "webmail is not installed on this server")
	}
	if _, err := os.Stat(e.Paths.MailDB); err != nil {
		return nil, perr(proto.CodeNotFound, "the mail server is not installed on this system")
	}

	defer e.Locks.Lock("mail")()
	removeStaleTokens(sso)
	db, err := openMailDB(e.Paths.MailDB)
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	var owner int64
	var login bool
	err = db.QueryRowContext(ctx, `SELECT owner_uid, login FROM mailboxes WHERE address=?`, a.Address).Scan(&owner, &login)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && owner != a.Owner.UID) {
		return nil, perr(proto.CodeNotFound, "no such mailbox")
	}
	if err != nil {
		return nil, err
	}
	if !login {
		return nil, perr(proto.CodeConflict, "this mailbox cannot sign in: it or its account is suspended")
	}

	pass, token := crypto.RandomToken(32), crypto.RandomToken(32)
	hash, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(webmailToken{User: a.Address, Pass: pass, Exp: time.Now().Add(webmailTokenTTL).Unix()}) //nolint:gosec // G117: short-lived one-time mailbox login token
	if err != nil {
		return nil, err
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM webmail_logins WHERE expires <= ?`, time.Now().Unix()); err != nil {
		return nil, err
	}
	if _, err := db.ExecContext(ctx, `INSERT OR REPLACE INTO webmail_logins(address,password,expires) VALUES (?,?,?)`,
		a.Address, "{BLF-CRYPT}"+string(hash), time.Now().Add(webmailLoginTTL).Unix()); err != nil {
		return nil, err
	}
	if err := e.writeWebmailToken(filepath.Join(sso, token), body, int(web.UID), int(web.GID)); err != nil {
		_, _ = db.ExecContext(ctx, `DELETE FROM webmail_logins WHERE address=?`, a.Address)
		return nil, err
	}
	return proto.WebmailLoginResult{Token: token, ExpiresIn: int(webmailTokenTTL.Seconds())}, nil
}

// writeWebmailToken creates a token file in a folder the webmail user controls: it never follows
// a link and changes ownership through the open file.
func (e *Env) writeWebmailToken(path string, body []byte, uid, gid int) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(body)
	if err == nil {
		err = e.FChown(f, uid, gid)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

// removeStaleTokens deletes token files nobody can use any more. It judges them by age alone and
// removes a planted link itself, never what it points to.
func removeStaleTokens(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, en := range ents {
		if st, err := en.Info(); err == nil && time.Since(st.ModTime()) > webmailTokenTTL {
			_ = os.Remove(filepath.Join(dir, en.Name()))
		}
	}
}
