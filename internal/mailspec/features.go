package mailspec

import (
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

// Limits per domain and per entry.
const (
	MaxForwarders   = 500
	MaxDestinations = 20
	MaxLists        = 50
	MaxMembers      = 500
	MaxSpamEntries  = 200
	MaxInterval     = 30 // days between two answers to one sender
	maxSubject      = 200
	maxBody         = 5000
)

// ReplyDomain is the made-up domain whose mail Postfix hands to the automatic-reply program.
// ".invalid" can never be a real domain, and Address refuses it.
const ReplyDomain = "hostrix-reply.invalid"

var reAnyLocal = regexp.MustCompile(`^[a-z0-9_]([a-z0-9._+-]{0,62}[a-z0-9_-])?$`)

// Address checks and lowercases an address mail may be sent to. The grammar keeps out everything
// that could mean something else to Postfix: lists, quotes, pipes and paths.
func Address(s string) (string, error) {
	s = strings.ToLower(s)
	at := strings.LastIndexByte(s, '@')
	if at < 1 || len(s) > 254 || !reAnyLocal.MatchString(s[:at]) || strings.Contains(s[:at], "..") {
		return "", bad("%q is not an e-mail address", s)
	}
	d, err := validate.Domain(s[at+1:])
	if err != nil || d != s[at+1:] || strings.HasSuffix(d, ".invalid") {
		return "", bad("%q is not an e-mail address", s)
	}
	return s, nil
}

// addresses checks a list of destinations: valid, lowercase, no repeats.
func addresses(list []string, max int, what string) error {
	if len(list) == 0 || len(list) > max {
		return bad("%s needs 1 to %d addresses", what, max)
	}
	seen := map[string]bool{}
	for _, a := range list {
		n, err := Address(a)
		if err != nil {
			return err
		}
		if n != a || seen[a] {
			return bad("%s: addresses must be lowercase and listed once", what)
		}
		seen[a] = true
	}
	return nil
}

// SenderEntry checks an entry of a trusted or blocked list: an address or "@domain".
func SenderEntry(s string) error {
	if name, ok := strings.CutPrefix(s, "@"); ok {
		if d, err := validate.Domain(name); err != nil || d != name {
			return bad("%q is not an address or @domain", s)
		}
		return nil
	}
	if n, err := Address(s); err != nil || n != s {
		return bad("%q is not an address or @domain", s)
	}
	return nil
}

func date(s string) (time.Time, error) { return time.Parse(time.DateOnly, s) }

// Reply checks an automatic reply.
func Reply(r *proto.MailReply) error {
	if err := LocalPart(r.Local); err != nil {
		return err
	}
	if strings.TrimSpace(r.Subject) == "" || len(r.Subject) > maxSubject || strings.ContainsFunc(r.Subject, unicode.IsControl) {
		return bad("the subject must be one line of 1 to %d characters", maxSubject)
	}
	if strings.TrimSpace(r.Body) == "" || len(r.Body) > maxBody || strings.ContainsRune(r.Body, 0) {
		return bad("the message must have 1 to %d characters", maxBody)
	}
	if r.IntervalDays < 1 || r.IntervalDays > MaxInterval {
		return bad("a sender gets at most one reply every 1 to 30 days")
	}
	switch r.Kind {
	case proto.ReplyAuto:
		if r.Starts != "" || r.Ends != "" {
			return bad("an autoresponder has no dates; use a vacation message")
		}
	case proto.ReplyVacation:
		from, err1 := date(r.Starts)
		to, err2 := date(r.Ends)
		if err1 != nil || err2 != nil || to.Before(from) {
			return bad("a vacation message needs a first and a last day")
		}
	default:
		return bad("unknown kind of reply")
	}
	return nil
}

// Spam checks the spam settings of a domain.
func Spam(s *proto.MailSpam) error {
	if s.Action != "off" && s.Action != "junk" && s.Action != "delete" {
		return bad("spam is either left alone, moved to Junk or deleted")
	}
	if s.Level < 2 || s.Level > 14 {
		return bad("the spam level is between 2 and 14")
	}
	for _, list := range [][]string{s.Allow, s.Block} {
		if len(list) > MaxSpamEntries {
			return bad("at most %d trusted and %d blocked senders", MaxSpamEntries, MaxSpamEntries)
		}
		for _, e := range list {
			if err := SenderEntry(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateFeatures checks forwarders, lists, automatic replies and spam settings of one domain.
func ValidateFeatures(d *proto.MailDomain) error {
	if len(d.Forwarders) > MaxForwarders || len(d.Lists) > MaxLists {
		return bad("at most %d forwarders and %d mailing lists per domain", MaxForwarders, MaxLists)
	}
	boxes := map[string]bool{}
	for _, b := range d.Mailboxes {
		boxes[b.Local] = true
	}
	forwards := map[string]bool{}
	for _, f := range d.Forwarders {
		if err := LocalPart(f.Local); err != nil {
			return err
		}
		if forwards[f.Local] {
			return bad("%s is forwarded twice", f.Local)
		}
		forwards[f.Local] = true
		if err := addresses(f.To, MaxDestinations, "a forwarder"); err != nil {
			return err
		}
		if len(f.To) == 1 && f.To[0] == f.Local+"@"+d.Name {
			return bad("%s@%s would only forward to itself", f.Local, d.Name)
		}
	}
	lists := map[string]bool{}
	for _, l := range d.Lists {
		if err := LocalPart(l.Local); err != nil {
			return err
		}
		if boxes[l.Local] || forwards[l.Local] || lists[l.Local] {
			return bad("%s@%s is already in use", l.Local, d.Name)
		}
		lists[l.Local] = true
		if err := addresses(l.Members, MaxMembers, "a mailing list"); err != nil {
			return err
		}
		for _, m := range l.Members {
			if m == l.Local+"@"+d.Name {
				return bad("a mailing list cannot be its own member")
			}
		}
	}
	replies := map[[2]string]bool{}
	for i := range d.Replies {
		r := &d.Replies[i]
		if err := Reply(r); err != nil {
			return err
		}
		if !boxes[r.Local] && !forwards[r.Local] {
			return bad("%s@%s is neither a mailbox nor a forwarder", r.Local, d.Name)
		}
		if replies[[2]string{r.Local, r.Kind}] {
			return bad("%s has two replies of one kind", r.Local)
		}
		replies[[2]string{r.Local, r.Kind}] = true
	}
	if d.Spam != nil {
		return Spam(d.Spam)
	}
	return nil
}

// Aliases maps each address of the domain that Postfix must expand to where its mail goes.
func Aliases(d *proto.MailDomain) map[string][]string {
	boxes := map[string]bool{}
	for _, b := range d.Mailboxes {
		boxes[b.Local] = true
	}
	out := map[string][]string{}
	add := func(local string, to ...string) {
		a := local + "@" + d.Name
		for _, t := range to {
			seen := false
			for _, have := range out[a] {
				seen = seen || have == t
			}
			if !seen {
				out[a] = append(out[a], t)
			}
		}
	}
	forwards := map[string]bool{}
	for _, f := range d.Forwarders {
		forwards[f.Local] = true
		self := f.Local + "@" + d.Name
		if f.KeepCopy && boxes[f.Local] {
			add(f.Local, self) // an address that expands to itself is also delivered here
		}
		for _, t := range f.To {
			if t != self {
				add(f.Local, t)
			}
		}
	}
	for _, r := range d.Replies {
		if !forwards[r.Local] {
			add(r.Local, r.Local+"@"+d.Name)
		}
		add(r.Local, r.Local+"="+d.Name+"@"+ReplyDomain)
	}
	for _, l := range d.Lists {
		add(l.Local, l.Members...)
	}
	return out
}

// SieveScript is the delivery filter of a domain's mailboxes, or "" when nothing is filtered.
// The entries must have been validated: none of them can leave a quoted string.
func SieveScript(s *proto.MailSpam) string {
	if s == nil || s.Action == "off" {
		return ""
	}
	senders := func(list []string) []string {
		var full, domains []string
		for _, e := range list {
			if d, ok := strings.CutPrefix(e, "@"); ok {
				domains = append(domains, `"`+d+`"`)
			} else {
				full = append(full, `"`+e+`"`)
			}
		}
		var tests []string
		if len(full) > 0 {
			tests = append(tests, `address :is :all "from" [`+strings.Join(full, ", ")+`]`)
		}
		if len(domains) > 0 {
			tests = append(tests, `address :is :domain "from" [`+strings.Join(domains, ", ")+`]`)
		}
		return tests
	}
	spam := append(senders(s.Block), `header :contains "X-Spam-Level" "`+strings.Repeat("*", s.Level)+`"`)
	action := `fileinto :create "Junk";`
	if s.Action == "delete" {
		action = "discard;"
	}
	var b strings.Builder
	b.WriteString("# Managed by Hostrix\nrequire [\"fileinto\", \"mailbox\"];\n")
	if trusted := senders(s.Allow); len(trusted) > 0 {
		b.WriteString("if anyof (" + strings.Join(trusted, ",\n    ") + ") {\n  keep;\n  stop;\n}\n")
	}
	b.WriteString("if anyof (" + strings.Join(spam, ",\n    ") + ") {\n  " + action + "\n  stop;\n}\n")
	return b.String()
}
