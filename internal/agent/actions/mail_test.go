//go:build linux

package actions

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/hostrix/hostrix/internal/mailspec"
	"github.com/hostrix/hostrix/internal/proto"
)

func newMailEnv(t *testing.T) *webT {
	t.Helper()
	w := newWebEnv(t)
	root := t.TempDir()
	w.Paths.MailDB = filepath.Join(root, "mail.db")
	w.Paths.DKIMDir = filepath.Join(root, "dkim")
	if err := os.MkdirAll(w.Paths.DKIMDir, 0o750); err != nil {
		t.Fatal(err)
	}
	w.f.users[mailGroup] = &pwEntry{Name: mailGroup, UID: 980, GID: 980, Home: "/nonexistent"}
	w.f.users[rspamdUser] = &pwEntry{Name: rspamdUser, UID: 981, GID: 981, Home: "/nonexistent"}
	w.addAccount("alice", 10000)
	w.addAccount("bobby", 10001)
	return w
}

func mailArgs(t *testing.T, user string, uid int64, domain string, locals ...string) proto.MailSyncArgs {
	t.Helper()
	key, err := mailspec.GenerateDKIM()
	if err != nil {
		t.Fatal(err)
	}
	h, err := bcrypt.GenerateFromPassword([]byte("a long password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	d := proto.MailDomain{Name: domain, Selector: mailspec.Selector, Key: string(key)}
	for _, l := range locals {
		d.Mailboxes = append(d.Mailboxes, proto.Mailbox{Local: l, Hash: string(h), QuotaMB: 100, Login: true})
	}
	return proto.MailSyncArgs{Owner: proto.Owner{Username: user, UID: uid, GID: uid}, Domains: []proto.MailDomain{d}}
}

func runMail(t *testing.T, w *webT, a proto.MailSyncArgs) error {
	t.Helper()
	ctx := context.WithValue(context.Background(), actorKey{}, proto.Actor{Role: "admin", Username: "boss"})
	_, err := mailSync(ctx, w.Env, raw(t, a))
	return err
}

func queryOne(t *testing.T, w *webT, q string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+w.Paths.MailDB)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var s string
	if err := db.QueryRow(q).Scan(&s); err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	return s
}

func TestMailSyncPublishesMailboxes(t *testing.T) {
	w := newMailEnv(t)
	if err := runMail(t, w, mailArgs(t, "alice", 10000, "example.com", "info")); err != nil {
		t.Fatal(err)
	}
	got := queryOne(t, w, `SELECT uid || ' ' || gid || ' ' || home || ' ' || quota_rule || ' ' || login FROM mailboxes WHERE address='info@example.com'`)
	want := "10000 10000 " + filepath.Join(w.home("alice"), "mail", "example.com", "info") + " *:storage=100M 1"
	if got != want {
		t.Errorf("row = %q, want %q", got, want)
	}
	if h := queryOne(t, w, `SELECT password FROM mailboxes`); len(h) < 20 || h[:11] != "{BLF-CRYPT}" {
		t.Errorf("password field: %q", h)
	}
	if _, err := os.Stat(filepath.Join(w.Paths.DKIMDir, "example.com.hostrix.key")); err != nil {
		t.Errorf("DKIM key not written: %v", err)
	}
}

func TestMailSyncReplacesOnlyTheOwner(t *testing.T) {
	w := newMailEnv(t)
	for _, a := range []proto.MailSyncArgs{mailArgs(t, "alice", 10000, "example.com", "info"), mailArgs(t, "bobby", 10001, "other.org", "me")} {
		if err := runMail(t, w, a); err != nil {
			t.Fatal(err)
		}
	}
	if err := runMail(t, w, proto.MailSyncArgs{Owner: proto.Owner{Username: "alice", UID: 10000, GID: 10000}}); err != nil {
		t.Fatal(err)
	}
	if n := queryOne(t, w, `SELECT group_concat(address) FROM mailboxes`); n != "me@other.org" {
		t.Errorf("mailboxes: %q", n)
	}
	if _, err := os.Stat(filepath.Join(w.Paths.DKIMDir, "example.com.hostrix.key")); !os.IsNotExist(err) {
		t.Error("the removed domain keeps its DKIM key")
	}
	if _, err := os.Stat(filepath.Join(w.Paths.DKIMDir, "other.org.hostrix.key")); err != nil {
		t.Error("another account's DKIM key was removed")
	}
}

func TestMailSyncRefusesAnotherAccountsDomain(t *testing.T) {
	w := newMailEnv(t)
	if err := runMail(t, w, mailArgs(t, "alice", 10000, "example.com", "info")); err != nil {
		t.Fatal(err)
	}
	if err := runMail(t, w, mailArgs(t, "bobby", 10001, "example.com", "thief")); err == nil {
		t.Fatal("a domain was taken over")
	}
	if n := queryOne(t, w, `SELECT group_concat(address) FROM mailboxes`); n != "info@example.com" {
		t.Errorf("mailboxes: %q", n)
	}
}

func TestMailSyncValidates(t *testing.T) {
	w := newMailEnv(t)
	for name, change := range map[string]func(*proto.MailSyncArgs){
		"local part": func(a *proto.MailSyncArgs) { a.Domains[0].Mailboxes[0].Local = "../x" },
		"domain":     func(a *proto.MailSyncArgs) { a.Domains[0].Name = "../etc" },
		"selector":   func(a *proto.MailSyncArgs) { a.Domains[0].Selector = "../x" },
		"hash":       func(a *proto.MailSyncArgs) { a.Domains[0].Mailboxes[0].Hash = "plain" },
		"key":        func(a *proto.MailSyncArgs) { a.Domains[0].Key = "garbage" },
		"purge":      func(a *proto.MailSyncArgs) { a.Purge = []proto.MailRef{{Domain: "example.com", Local: ".."}} },
	} {
		a := mailArgs(t, "alice", 10000, "example.com", "info")
		change(&a)
		if err := runMail(t, w, a); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestMailPurgeStaysInsideTheHome(t *testing.T) {
	w := newMailEnv(t)
	box := filepath.Join(w.home("alice"), "mail", "example.com", "old")
	outside := t.TempDir()
	for _, d := range []string{box, filepath.Join(outside, "old")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a := mailArgs(t, "alice", 10000, "example.com", "info")
	a.Purge = []proto.MailRef{{Domain: "example.com", Local: "old"}}
	if err := runMail(t, w, a); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(box); !os.IsNotExist(err) {
		t.Error("mail of the deleted mailbox is still there")
	}
	// the tenant replaces the domain folder with a link pointing outside the home
	dom := filepath.Join(w.home("alice"), "mail", "example.com")
	if err := os.RemoveAll(dom); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, dom); err != nil {
		t.Fatal(err)
	}
	_ = runMail(t, w, a)
	if _, err := os.Stat(filepath.Join(outside, "old")); err != nil {
		t.Error("purge followed a symlink out of the home")
	}
}

func TestRemoveAccountMail(t *testing.T) {
	w := newMailEnv(t)
	if got := w.removeAccountMail(context.Background(), 10000); len(got) != 0 { // mail never set up
		t.Errorf("warnings without mail: %v", got)
	}
	if err := runMail(t, w, mailArgs(t, "alice", 10000, "example.com", "info")); err != nil {
		t.Fatal(err)
	}
	if got := w.removeAccountMail(context.Background(), 10000); len(got) != 0 {
		t.Errorf("warnings: %v", got)
	}
	if n := queryOne(t, w, `SELECT count(*) FROM domains`); n != "0" {
		t.Errorf("domains left: %s", n)
	}
}
