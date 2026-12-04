//go:build linux

package actions

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/hostrix/hostrix/internal/proto"
)

func execMail(t *testing.T, w *webT, q string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+w.Paths.MailDB)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

// openedWebmail publishes mail for two accounts and gives every mailbox a temporary login.
func openedWebmail(t *testing.T) (*webT, proto.MailSyncArgs) {
	t.Helper()
	w := newMailEnv(t)
	alice := mailArgs(t, "alice", 10000, "example.com", "info")
	for _, a := range []proto.MailSyncArgs{alice, mailArgs(t, "bobby", 10001, "other.org", "me")} {
		if err := runMail(t, w, a); err != nil {
			t.Fatal(err)
		}
	}
	for _, box := range []string{"info@example.com", "me@other.org"} {
		execMail(t, w, `INSERT INTO webmail_logins(address,password,expires) VALUES (?, 'hash', 9999999999)`, box)
	}
	return w, alice
}

func logins(t *testing.T, w *webT) string {
	return queryOne(t, w, `SELECT coalesce(group_concat(address),'') FROM (SELECT address FROM webmail_logins ORDER BY address)`)
}

func TestMailSyncKeepsWebmailLoginOfUnchangedMailbox(t *testing.T) {
	w, alice := openedWebmail(t)
	alice.Domains[0].Mailboxes[0].QuotaMB = 500 // something else changed
	if err := runMail(t, w, alice); err != nil {
		t.Fatal(err)
	}
	if got := logins(t, w); got != "info@example.com,me@other.org" {
		t.Errorf("logins: %q", got)
	}
}

func TestMailSyncDropsWebmailLoginOnPasswordChangeSuspensionAndRemoval(t *testing.T) {
	h, err := bcrypt.GenerateFromPassword([]byte("a new long password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*proto.MailSyncArgs){
		"password changed": func(a *proto.MailSyncArgs) { a.Domains[0].Mailboxes[0].Hash = string(h) },
		"suspended":        func(a *proto.MailSyncArgs) { a.Domains[0].Mailboxes[0].Login = false },
		"mailbox removed":  func(a *proto.MailSyncArgs) { a.Domains[0].Mailboxes = nil },
		"domain removed":   func(a *proto.MailSyncArgs) { a.Domains = nil },
	} {
		t.Run(name, func(t *testing.T) {
			w, alice := openedWebmail(t)
			change(&alice)
			if err := runMail(t, w, alice); err != nil {
				t.Fatal(err)
			}
			if got := logins(t, w); got != "me@other.org" {
				t.Errorf("logins: %q", got)
			}
		})
	}
}

func TestRemoveAccountMailDropsWebmailLogins(t *testing.T) {
	w, _ := openedWebmail(t)
	if warn := w.removeAccountMail(t.Context(), 10000); len(warn) != 0 {
		t.Fatal(warn)
	}
	if got := logins(t, w); got != "me@other.org" {
		t.Errorf("logins: %q", got)
	}
}

// webmailEnv publishes alice's and bobby's mail on a server that has webmail.
func webmailEnv(t *testing.T) *webT {
	t.Helper()
	w := newMailEnv(t)
	for _, a := range []proto.MailSyncArgs{mailArgs(t, "alice", 10000, "example.com", "info"), mailArgs(t, "bobby", 10001, "other.org", "me")} {
		if err := runMail(t, w, a); err != nil {
			t.Fatal(err)
		}
	}
	w.Paths.WebmailDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(w.Paths.WebmailDir, "sso"), 0o700); err != nil {
		t.Fatal(err)
	}
	w.f.users[w.Paths.WebmailUser] = &pwEntry{Name: w.Paths.WebmailUser, UID: 982, GID: 982, Home: "/nonexistent"}
	return w
}

func webLogin(t *testing.T, w *webT, actor, user string, uid int64, address string) (proto.WebmailLoginResult, error) {
	t.Helper()
	ctx := context.WithValue(context.Background(), actorKey{}, proto.Actor{Role: "user", Username: actor})
	out, err := webmailLogin(ctx, w.Env, raw(t, proto.WebmailLoginArgs{Owner: proto.Owner{Username: user, UID: uid, GID: uid}, Address: address}))
	if err != nil {
		return proto.WebmailLoginResult{}, err
	}
	return out.(proto.WebmailLoginResult), nil
}

func tokens(t *testing.T, w *webT) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(w.Paths.WebmailDir, "sso"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func TestWebmailLoginIssuesTokenForOwnMailbox(t *testing.T) {
	w := webmailEnv(t)
	var chowned []int
	w.FChown = func(_ *os.File, uid, gid int) error { chowned = []int{uid, gid}; return nil }
	res, err := webLogin(t, w, "alice", "alice", 10000, "info@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Token) != 43 || res.ExpiresIn != 60 {
		t.Errorf("result: %+v", res)
	}
	p := filepath.Join(w.Paths.WebmailDir, "sso", res.Token)
	body, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var tok struct {
		User, Pass string
		Exp        int64
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if tok.User != "info@example.com" || tok.Exp < now || tok.Exp > now+60 {
		t.Errorf("token file: %+v", tok)
	}
	hash := queryOne(t, w, `SELECT password FROM webmail_logins WHERE address='info@example.com'`)
	if !strings.HasPrefix(hash, "{BLF-CRYPT}") || bcrypt.CompareHashAndPassword([]byte(strings.TrimPrefix(hash, "{BLF-CRYPT}")), []byte(tok.Pass)) != nil {
		t.Errorf("stored hash does not match the temporary password: %q", hash)
	}
	if exp := queryOne(t, w, `SELECT CAST(expires AS TEXT) FROM webmail_logins`); exp < "1" {
		t.Error("no expiry")
	}
	if n := queryOne(t, w, `SELECT count(*) FROM webmail_logins WHERE expires > CAST(strftime('%s','now') AS INTEGER) AND expires <= CAST(strftime('%s','now') AS INTEGER) + 28800`); n != "1" {
		t.Error("the temporary password must expire within 8 hours")
	}
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("token file mode: %v", err)
	}
	if len(chowned) != 2 || chowned[0] != 982 {
		t.Errorf("token file not given to the webmail user: %v", chowned)
	}
	// a second click replaces the temporary password
	if _, err := webLogin(t, w, "alice", "alice", 10000, "info@example.com"); err != nil {
		t.Fatal(err)
	}
	if n := queryOne(t, w, `SELECT count(*) FROM webmail_logins`); n != "1" {
		t.Errorf("rows: %s", n)
	}
}

func TestWebmailLoginRefusesForeignSuspendedAndUnknownMailbox(t *testing.T) {
	w := webmailEnv(t)
	execMail(t, w, `INSERT INTO mailboxes(address,domain,owner_uid,uid,gid,home,password,quota_rule,login) VALUES ('off@example.com','example.com',10000,10000,10000,'/x','h','q',0)`)
	for name, c := range map[string]struct{ actor, address string }{
		"another account's mailbox": {"alice", "me@other.org"},
		"suspended":                 {"alice", "off@example.com"},
		"unknown":                   {"alice", "nobody@example.com"},
		"somebody else asking":      {"bobby", "info@example.com"},
		"administrator":             {"boss", "info@example.com"},
	} {
		if _, err := webLogin(t, w, c.actor, "alice", 10000, c.address); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if n := queryOne(t, w, `SELECT count(*) FROM webmail_logins`); n != "0" || len(tokens(t, w)) != 0 {
		t.Errorf("something was written: %s rows, %v", n, tokens(t, w))
	}
}

func TestWebmailTokenDoesNotFollowPlantedLinks(t *testing.T) {
	w := webmailEnv(t)
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(w.Paths.WebmailDir, "sso", "planted")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if err := w.writeWebmailToken(link, []byte("new"), 982, 982); err == nil {
		t.Error("wrote through a planted link")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Errorf("victim: %q", b)
	}
}

func TestWebmailLoginRemovesStaleTokensAndExpiredRows(t *testing.T) {
	w := webmailEnv(t)
	sso := filepath.Join(w.Paths.WebmailDir, "sso")
	old := filepath.Join(sso, ".used-abc")
	if err := os.WriteFile(old, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	execMail(t, w, `INSERT INTO webmail_logins(address,password,expires) VALUES ('me@other.org','hash',1)`)
	res, err := webLogin(t, w, "alice", "alice", 10000, "info@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got := tokens(t, w); len(got) != 1 || got[0] != res.Token {
		t.Errorf("token folder: %v", got)
	}
	if got := logins(t, w); got != "info@example.com" {
		t.Errorf("logins: %q", got)
	}
}

func TestWebmailLoginWithoutWebmail(t *testing.T) {
	w := webmailEnv(t)
	delete(w.f.users, w.Paths.WebmailUser)
	_, err := webLogin(t, w, "alice", "alice", 10000, "info@example.com")
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != proto.CodeNotFound {
		t.Errorf("err = %v", err)
	}
}
