package autoreply

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type sent struct {
	to  string
	msg string
}

func program(t *testing.T) (*Program, *[]sent) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "replies", "a.test"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "replies", "a.test", "info.json"),
		[]byte(`[{"local_part":"info","kind":"autoresponder","subject":"Got it","body":"Thanks","interval_days":2}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out []sent
	return &Program{ReplyDir: filepath.Join(dir, "replies"), StateDir: filepath.Join(dir, "state"),
		Send: func(_ context.Context, to string, msg []byte) error {
			out = append(out, sent{to, string(msg)})
			return nil
		}}, &out
}

const letter = "From: Jane <jane@x.org>\r\nTo: info@a.test\r\nSubject: hello\r\nMessage-ID: <1@x.org>\r\n\r\nhi\r\n"

func TestOneReplyPerSenderAndInterval(t *testing.T) {
	p, out := program(t)
	day := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	deliver := func(sender string, at time.Time) {
		t.Helper()
		if err := p.Deliver(context.Background(), sender, "info=a.test", strings.NewReader(letter), at); err != nil {
			t.Fatal(err)
		}
	}
	deliver("jane@x.org", day)
	deliver("Jane@X.org", day.Add(time.Hour))
	deliver("tom@x.org", day.Add(time.Hour))
	if len(*out) != 2 || (*out)[0].to != "jane@x.org" || !strings.Contains((*out)[0].msg, "Subject: Got it") {
		t.Fatalf("%+v", *out)
	}
	deliver("jane@x.org", day.Add(49*time.Hour))
	if len(*out) != 3 {
		t.Errorf("after the interval: %d", len(*out))
	}
}

// A reply goes out without anybody signing in, so it must never reach a list that only
// signed-in senders may write to: a forged sender address would be a way in.
func TestNoReplyToAClosedList(t *testing.T) {
	p, out := program(t)
	if err := os.WriteFile(filepath.Join(p.ReplyDir, RestrictedFile), []byte(`["team@b.test"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Deliver(context.Background(), "Team@B.test", "info=a.test", strings.NewReader(letter), time.Now()); err != nil || len(*out) != 0 {
		t.Errorf("%v %+v", err, *out)
	}
}

// Anybody can make up sender addresses; the notes about who was answered must not pile up.
func TestOldMarksAreRemoved(t *testing.T) {
	p, _ := program(t)
	day := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	for i, at := range []time.Time{day, day.Add(40 * 24 * time.Hour)} {
		if err := p.Deliver(context.Background(), []string{"a@x.org", "b@x.org"}[i], "info=a.test", strings.NewReader(letter), at); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(p.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("marks: %d", n)
	}
}

func TestNothingIsSent(t *testing.T) {
	p, out := program(t)
	for _, c := range [][2]string{
		{"", "info=a.test"},              // a bounce
		{"MAILER-DAEMON", "info=a.test"}, // a bounce
		{"jane@x.org", "ghost=a.test"},   // no reply set up
		{"jane@x.org", "info=..=a.test"}, // not an address
		{"jane@x.org", "../../etc/passwd=a.test"},
		{"jane@x.org", "info"},
	} {
		if err := p.Deliver(context.Background(), c[0], c[1], strings.NewReader(letter), time.Now()); err != nil {
			t.Errorf("%v: %v", c, err)
		}
	}
	bulk := "To: info@a.test\r\nPrecedence: bulk\r\n\r\nx\r\n"
	if err := p.Deliver(context.Background(), "jane@x.org", "info=a.test", strings.NewReader(bulk), time.Now()); err != nil || len(*out) != 0 {
		t.Errorf("%v %+v", err, *out)
	}
}
