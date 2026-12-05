//go:build linux

package install

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/agent/actions"
)

func TestPostfixIsSetUpForTheMailFeatures(t *testing.T) {
	main := postfixMain("panel.test")
	for _, want := range []string{
		"virtual_alias_maps = proxy:sqlite:/etc/postfix/hostrix-aliases.cf",
		"authorized_submit_users = root, hostrix-reply\n", // the reply program, and still no hosting account
		"transport_maps = inline:{ hostrix-reply.invalid=hostrix-reply: }",
		"check_recipient_access inline:{ hostrix-reply.invalid=reject }", // nobody may write to the reply program
		"check_recipient_access proxy:sqlite:/etc/postfix/hostrix-restricted.cf",
		"hostrix-reply_destination_recipient_limit = 1",
	} {
		if !strings.Contains(main, want) {
			t.Errorf("main.cf lacks %q", want)
		}
	}
	if strings.Count(main, "authorized_submit_users") != 1 {
		t.Error("set twice")
	}
	if !strings.Contains(replyService, "user=hostrix-reply ") || !strings.Contains(replyService, "autoreply ${sender} ${user}") {
		t.Error(replyService)
	}
	if !strings.Contains(dovecotConf("panel.test"), "!include_try /etc/dovecot/hostrix-sieve.conf") {
		t.Error("spam filters are not loaded")
	}
}

// A forwarder of one account must not open another account's closed list, whichever was made first.
func TestAliasQueryKeepsOutOfOtherAccountsClosedLists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mail.db")
	if err := actions.InitMailDB(path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`INSERT INTO aliases(address,destination,owner_uid) VALUES
		('trick@a.test','team@b.test',1), ('trick@a.test','x@y.org',1), ('office@b.test','team@b.test',2);
		INSERT INTO restricted(address,owner_uid) VALUES ('team@b.test',2)`); err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]string{"trick@a.test": "x@y.org", "office@b.test": "team@b.test"} {
		var got string
		if err := db.QueryRow(`SELECT group_concat(destination) FROM (` + strings.ReplaceAll(aliasQuery, "%s", address) + `)`).Scan(&got); err != nil || got != want {
			t.Errorf("%s: %q %v", address, got, err)
		}
	}
}

func upgradeRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	putIn(t, root, "/etc/postfix/main.cf", "# Managed by Hostrix\nmyhostname = mail.example.com\n# kept\n")
	putIn(t, root, "/etc/postfix/master.cf", "smtp inet n - y - - smtpd\n")
	putIn(t, root, "/etc/dovecot/dovecot.conf", "# Managed by Hostrix\nprotocols = imap pop3 lmtp\n")
	if err := os.MkdirAll(filepath.Join(root, "var/lib/hostrix-mail"), 0o751); err != nil {
		t.Fatal(err)
	}
	return root
}

func upgrade(root string, f *aptFake) error {
	return upgradeMail(context.Background(), MailOptions{Run: f, Root: root, Plat: noble},
		func(string) ([2]int, error) { return [2]int{os.Getuid(), os.Getgid()}, nil },
		func(string, int, int) error { return nil })
}

func TestMailUpgrade(t *testing.T) {
	root, f := upgradeRoot(t), &aptFake{}
	if err := upgrade(root, f); err != nil {
		t.Fatal(err, f.calls)
	}
	for _, want := range []string{"--no-remove dovecot-sieve", "postconf -e authorized_submit_users = root, hostrix-reply",
		"postconf -M hostrix-reply/unix=", "postfix check", "doveconf -n", "rspamadm configtest", "systemctl restart postfix.service"} {
		if !f.ran(want) {
			t.Errorf("not run: %s\n%v", want, f.calls)
		}
	}
	if s := readIn(t, root, "/etc/dovecot/dovecot.conf"); strings.Count(s, "!include_try /etc/dovecot/hostrix-sieve.conf") != 1 || !strings.Contains(s, "protocols = imap") {
		t.Error(s)
	}
	if s := readIn(t, root, "/var/lib/hostrix-mail/features"); strings.TrimSpace(s) != actions.MailFeaturesVersion {
		t.Error(s)
	}
	if s := readIn(t, root, "/etc/rspamd/local.d/milter_headers.conf"); !strings.Contains(s, `"remove-headers", "x-spam-level"`) {
		t.Error("no spam level header")
	}
}

// a failed update puts the files back and leaves the mail server running
func TestMailUpgradeFailureChangesNothing(t *testing.T) {
	root, f := upgradeRoot(t), &aptFake{failOn: "rspamadm"}
	before := readIn(t, root, "/etc/dovecot/dovecot.conf")
	if err := upgrade(root, f); err == nil {
		t.Fatal("no error")
	}
	if readIn(t, root, "/etc/dovecot/dovecot.conf") != before {
		t.Error("dovecot.conf not restored")
	}
	for _, p := range []string{"/var/lib/hostrix-mail/features", "/etc/postfix/hostrix-aliases.cf", "/etc/rspamd/local.d/milter_headers.conf"} {
		if !gone(root, p) {
			t.Errorf("left behind: %s", p)
		}
	}
	if f.ran("systemctl disable") || !f.ran("systemctl restart postfix.service") {
		t.Errorf("%v", f.calls)
	}
}

func TestMailUpgradeLeavesOthersAlone(t *testing.T) {
	root, f := upgradeRoot(t), &aptFake{}
	putIn(t, root, "/etc/postfix/main.cf", "myhostname = mail.example.com\n")
	if err := upgrade(root, f); err == nil || len(f.calls) != 0 {
		t.Errorf("%v %v", err, f.calls)
	}
}
