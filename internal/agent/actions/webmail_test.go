//go:build linux

package actions

import (
	"database/sql"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/hostrix/hostrix/internal/proto"
)

func execMail(t *testing.T, w *webT, q string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+w.Paths.MailDB)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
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
