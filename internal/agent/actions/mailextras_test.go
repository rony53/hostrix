//go:build linux

package actions

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func newExtrasEnv(t *testing.T, upgraded bool) *webT {
	t.Helper()
	w := newMailEnv(t)
	dir := filepath.Dir(w.Paths.MailDB)
	w.Paths.ReplyDir, w.Paths.SieveDir = filepath.Join(dir, "replies"), filepath.Join(dir, "sieve")
	w.Paths.MailFeatures = filepath.Join(dir, "features")
	w.f.users[replyUser] = &pwEntry{Name: replyUser, UID: 982, GID: 982, Home: "/nonexistent"}
	if upgraded {
		mustWrite(t, w.Paths.MailFeatures, mailFeaturesVersion)
	}
	return w
}

func extraArgs(t *testing.T) proto.MailSyncArgs {
	a := mailArgs(t, "alice", 10000, "example.com", "info")
	d := &a.Domains[0]
	d.Forwarders = []proto.MailForward{{Local: "sales", To: []string{"me@elsewhere.org"}}}
	d.Lists = []proto.MailList{{Local: "team", Members: []string{"info@example.com", "x@elsewhere.org"}, Restricted: true},
		{Local: "news", Members: []string{"info@example.com"}}}
	d.Replies = []proto.MailReply{{Local: "info", Kind: proto.ReplyAuto, Subject: "Got it", Body: "Thanks", IntervalDays: 1}}
	d.Spam = &proto.MailSpam{Action: "junk", Level: 6}
	return a
}

func TestMailExtrasAreRefusedUntilTheServerHasThem(t *testing.T) {
	w := newExtrasEnv(t, false)
	if err := runMail(t, w, extraArgs(t)); err == nil || !strings.Contains(err.Error(), "update the mail server") {
		t.Errorf("%v", err)
	}
	if err := runMail(t, w, mailArgs(t, "alice", 10000, "example.com", "info")); err != nil {
		t.Errorf("plain mailboxes keep working: %v", err)
	}
}

func TestMailExtrasArePublished(t *testing.T) {
	w := newExtrasEnv(t, true)
	if err := runMail(t, w, extraArgs(t)); err != nil {
		t.Fatal(err)
	}
	all := func(address string) string {
		return queryOne(t, w, `SELECT group_concat(destination, ' ') FROM aliases WHERE address='`+address+`'`)
	}
	if s := all("info@example.com"); s != "info@example.com info=example.com@hostrix-reply.invalid" {
		t.Errorf("%q", s)
	}
	if s := all("sales@example.com"); s != "me@elsewhere.org" {
		t.Errorf("%q", s)
	}
	if s := queryOne(t, w, `SELECT group_concat(address) FROM restricted`); s != "team@example.com" {
		t.Errorf("restricted: %q", s)
	}
	if b, err := os.ReadFile(filepath.Join(w.Paths.ReplyDir, "_restricted")); err != nil || string(b) != `["team@example.com"]` {
		t.Errorf("closed lists for the reply program: %s %v", b, err)
	}
	reply := filepath.Join(w.Paths.ReplyDir, "example.com", "info.json")
	if b, err := os.ReadFile(reply); err != nil || !strings.Contains(string(b), "Got it") {
		t.Errorf("%s %v", b, err)
	}
	script := filepath.Join(w.Paths.SieveDir, "example.com", "info.sieve")
	if b, err := os.ReadFile(script); err != nil || !strings.Contains(string(b), "X-Spam-Level") {
		t.Errorf("%s %v", b, err)
	}
	if w.f.called("sievec "+script) != 1 {
		t.Errorf("not compiled: %v", w.f.calls)
	}

	// everything switched off again: nothing is left behind
	if err := runMail(t, w, mailArgs(t, "alice", 10000, "example.com", "info")); err != nil {
		t.Fatal(err)
	}
	if s := queryOne(t, w, `SELECT count(*) FROM aliases`); s != "0" {
		t.Errorf("aliases left: %s", s)
	}
	for _, p := range []string{reply, script} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("left behind: %s", p)
		}
	}
}

func TestMailExtrasLeaveWithTheAccount(t *testing.T) {
	w := newExtrasEnv(t, true)
	if err := runMail(t, w, extraArgs(t)); err != nil {
		t.Fatal(err)
	}
	if warn := w.removeAccountMail(context.Background(), 10000); len(warn) > 0 {
		t.Fatal(warn)
	}
	if s := queryOne(t, w, `SELECT (SELECT count(*) FROM aliases) + (SELECT count(*) FROM restricted)`); s != "0" {
		t.Errorf("%s", s)
	}
	for _, d := range []string{w.Paths.ReplyDir, w.Paths.SieveDir} {
		if _, err := os.Stat(filepath.Join(d, "example.com")); !os.IsNotExist(err) {
			t.Errorf("left behind in %s", d)
		}
	}
}

func TestMailExtrasAreValidated(t *testing.T) {
	w := newExtrasEnv(t, true)
	a := extraArgs(t)
	a.Domains[0].Forwarders[0].To = []string{"a@b.org\nroot"}
	if err := runMail(t, w, a); err == nil {
		t.Error("accepted a forged destination")
	}
}
