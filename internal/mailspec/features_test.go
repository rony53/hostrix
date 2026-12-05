package mailspec

import (
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestAddress(t *testing.T) {
	if a, err := Address("Jane.Doe+news@Example.COM"); err != nil || a != "jane.doe+news@example.com" {
		t.Errorf("%q %v", a, err)
	}
	for _, bad := range []string{"", "a", "a@b", "@example.com", "a b@example.com", "a@example.com,c@d.org", "a\n@example.com",
		"|/bin/sh@example.com", `"a"@example.com`, "info=a.test@hostrix-reply.invalid", "x@thing.invalid", ".a@example.com", "a..b@example.com"} {
		if _, err := Address(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func box(local string) proto.Mailbox { return proto.Mailbox{Local: local} }

func goodDomain() proto.MailDomain {
	return proto.MailDomain{
		Name:      "a.test",
		Mailboxes: []proto.Mailbox{box("info"), box("bob")},
		Forwarders: []proto.MailForward{
			{Local: "info", To: []string{"me@elsewhere.org"}, KeepCopy: true},
			{Local: "sales", To: []string{"bob@a.test", "x@elsewhere.org"}},
		},
		Lists: []proto.MailList{{Local: "team", Members: []string{"bob@a.test", "carol@elsewhere.org"}, Restricted: true}},
		Replies: []proto.MailReply{
			{Local: "info", Kind: proto.ReplyAuto, Subject: "Got it", Body: "Thanks.", IntervalDays: 1},
			{Local: "sales", Kind: proto.ReplyVacation, Subject: "Away", Body: "Back soon.", Starts: "2026-12-20", Ends: "2026-12-31", IntervalDays: 3},
		},
		Spam: &proto.MailSpam{Action: "junk", Level: 6, Allow: []string{"friend@x.org", "@good.org"}, Block: []string{"@bad.org"}},
	}
}

func TestValidateFeatures(t *testing.T) {
	d := goodDomain()
	if err := ValidateFeatures(&d); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(d *proto.MailDomain){
		"forwarder name":           func(d *proto.MailDomain) { d.Forwarders[0].Local = "a/b" },
		"forwarder twice":          func(d *proto.MailDomain) { d.Forwarders[1].Local = "info" },
		"no destination":           func(d *proto.MailDomain) { d.Forwarders[0].To = nil },
		"bad destination":          func(d *proto.MailDomain) { d.Forwarders[0].To = []string{"a@b.org, c@d.org"} },
		"forwards only to itself":  func(d *proto.MailDomain) { d.Forwarders[1].To = []string{"sales@a.test"} },
		"too many destinations":    func(d *proto.MailDomain) { d.Forwarders[0].To = many(MaxDestinations + 1) },
		"list over a mailbox":      func(d *proto.MailDomain) { d.Lists[0].Local = "bob" },
		"list over a forwarder":    func(d *proto.MailDomain) { d.Lists[0].Local = "sales" },
		"list containing itself":   func(d *proto.MailDomain) { d.Lists[0].Members = []string{"team@a.test"} },
		"empty list":               func(d *proto.MailDomain) { d.Lists[0].Members = nil },
		"reply for nothing":        func(d *proto.MailDomain) { d.Replies[0].Local = "ghost" },
		"reply kind":               func(d *proto.MailDomain) { d.Replies[0].Kind = "other" },
		"subject with a new line":  func(d *proto.MailDomain) { d.Replies[0].Subject = "a\r\nBcc: x@y.org" },
		"empty body":               func(d *proto.MailDomain) { d.Replies[0].Body = " " },
		"vacation without dates":   func(d *proto.MailDomain) { d.Replies[1].Ends = "" },
		"vacation ends first":      func(d *proto.MailDomain) { d.Replies[1].Ends = "2026-12-01" },
		"not a date":               func(d *proto.MailDomain) { d.Replies[1].Starts = "tomorrow" },
		"interval":                 func(d *proto.MailDomain) { d.Replies[0].IntervalDays = 0 },
		"spam action":              func(d *proto.MailDomain) { d.Spam.Action = "run" },
		"spam level":               func(d *proto.MailDomain) { d.Spam.Level = 1 },
		"spam entry breaks a rule": func(d *proto.MailDomain) { d.Spam.Block = []string{`@a.org"] { discard; }`} },
	} {
		d := goodDomain()
		change(&d)
		if ValidateFeatures(&d) == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

func many(n int) []string {
	var out []string
	for i := range n {
		out = append(out, "u"+strings.Repeat("x", i%7+1)+string(rune('a'+i%26))+"@elsewhere.org")
	}
	return out
}

func TestAliases(t *testing.T) {
	d := goodDomain()
	got := Aliases(&d)
	for address, want := range map[string]string{
		// the mailbox keeps a copy, the message goes on, and the reply program gets one
		"info@a.test":  "info@a.test me@elsewhere.org info=a.test@hostrix-reply.invalid",
		"sales@a.test": "bob@a.test x@elsewhere.org sales=a.test@hostrix-reply.invalid",
		"team@a.test":  "bob@a.test carol@elsewhere.org",
	} {
		if s := strings.Join(got[address], " "); s != want {
			t.Errorf("%s: %q, want %q", address, s, want)
		}
	}
	if len(got) != 3 {
		t.Errorf("%v", got)
	}
	// a mailbox with only an automatic reply still receives its mail
	d = proto.MailDomain{Name: "a.test", Mailboxes: []proto.Mailbox{box("bob")},
		Replies: []proto.MailReply{{Local: "bob", Kind: proto.ReplyAuto}}}
	if s := strings.Join(Aliases(&d)["bob@a.test"], " "); s != "bob@a.test bob=a.test@hostrix-reply.invalid" {
		t.Errorf("%q", s)
	}
	// "keep a copy" without a mailbox must not make mail bounce
	d = proto.MailDomain{Name: "a.test", Forwarders: []proto.MailForward{{Local: "x", To: []string{"y@z.org"}, KeepCopy: true}}}
	if s := strings.Join(Aliases(&d)["x@a.test"], " "); s != "y@z.org" {
		t.Errorf("%q", s)
	}
}

func TestSieveScript(t *testing.T) {
	if s := SieveScript(nil); s != "" {
		t.Errorf("%q", s)
	}
	if s := SieveScript(&proto.MailSpam{Action: "off", Level: 6, Block: []string{"@bad.org"}}); s != "" {
		t.Errorf("filtering is off: %q", s)
	}
	s := SieveScript(&proto.MailSpam{Action: "junk", Level: 5, Allow: []string{"friend@x.org", "@good.org"}, Block: []string{"@bad.org"}})
	for _, want := range []string{`address :is :all "from" ["friend@x.org"]`, `address :is :domain "from" ["good.org"]`,
		`address :is :domain "from" ["bad.org"]`, `header :contains "X-Spam-Level" "*****"`, `fileinto :create "Junk";`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in:\n%s", want, s)
		}
	}
	if strings.Index(s, "friend@x.org") > strings.Index(s, "bad.org") {
		t.Errorf("trusted senders come first:\n%s", s)
	}
	if s := SieveScript(&proto.MailSpam{Action: "delete", Level: 8}); !strings.Contains(s, "discard;") || strings.Contains(s, "address ") {
		t.Errorf("%s", s)
	}
}

func headers(h ...string) mail.Header {
	out := mail.Header{"To": []string{"Info <info@a.test>"}}
	for i := 0; i+1 < len(h); i += 2 {
		out[h[i]] = []string{h[i+1]}
	}
	return out
}

// Automatic replies must never answer machines, lists, spam or mail that was not written to them.
func TestShouldReply(t *testing.T) {
	if why := NoReplyReason("someone@x.org", "info@a.test", headers()); why != "" {
		t.Errorf("a person gets a reply, not %q", why)
	}
	for _, sender := range []string{"", "MAILER-DAEMON", "mailer-daemon@x.org", "info@a.test", "owner-list@x.org", "list-request@x.org",
		"no-reply@x.org", "noreply@x.org", "bounces+123@x.org", "not an address"} {
		if NoReplyReason(sender, "info@a.test", headers()) == "" {
			t.Errorf("replied to %q", sender)
		}
	}
	for _, h := range [][]string{{"Auto-Submitted", "auto-replied"}, {"Precedence", "bulk"}, {"Precedence", "list"}, {"List-Id", "<l.x.org>"},
		{"List-Unsubscribe", "<mailto:x@y.org>"}, {"X-Auto-Response-Suppress", "All"}, {"X-Spam", "Yes"}, {"To", "other@a.test"}} {
		if NoReplyReason("someone@x.org", "info@a.test", headers(h...)) == "" {
			t.Errorf("replied despite %v", h)
		}
	}
	if why := NoReplyReason("someone@x.org", "info@a.test", headers("To", "x@y.org", "Cc", "info@a.test", "Auto-Submitted", "no")); why != "" {
		t.Errorf("copied in: %q", why)
	}
}

func TestPickReply(t *testing.T) {
	rs := []proto.MailReply{
		{Kind: proto.ReplyAuto, Subject: "auto"},
		{Kind: proto.ReplyVacation, Subject: "away", Starts: "2026-12-20", Ends: "2026-12-31"},
	}
	for day, want := range map[string]string{"2026-12-19": "auto", "2026-12-20": "away", "2026-12-31": "away", "2027-01-01": "auto"} {
		now, _ := time.Parse(time.DateOnly, day)
		if r := PickReply(rs, now.Add(23*time.Hour)); r == nil || r.Subject != want {
			t.Errorf("%s: %+v", day, r)
		}
	}
	now, _ := time.Parse(time.DateOnly, "2026-12-01")
	if r := PickReply(rs[1:], now); r != nil {
		t.Errorf("before the holiday: %+v", r)
	}
}

func TestComposeReply(t *testing.T) {
	msg := ComposeReply("info@a.test", "someone@x.org", &proto.MailReply{Subject: "Away — ছুটি", Body: "Line one\n.\nLine two"}, "<abc@x.org>",
		time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC))
	m, err := mail.ReadMessage(strings.NewReader(string(msg)))
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"From": "info@a.test", "To": "someone@x.org", "Auto-Submitted": "auto-replied", "In-Reply-To": "<abc@x.org>"} {
		if got := m.Header.Get(k); got != want {
			t.Errorf("%s: %q", k, got)
		}
	}
	if s := m.Header.Get("Subject"); !strings.HasPrefix(s, "=?utf-8?") {
		t.Errorf("subject: %q", s)
	}
	if NoReplyReason("someone@x.org", "someone@x.org", m.Header) == "" {
		t.Error("our own reply must never be answered")
	}
}
