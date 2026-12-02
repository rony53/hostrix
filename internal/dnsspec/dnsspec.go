// Package dnsspec validates DNS records and turns them into PowerDNS rrsets. It is shared by the
// API (validate before persisting) and the agent (validate again before publishing).
package dnsspec

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", validate.ErrInvalid, fmt.Sprintf(format, a...))
}

var (
	reLabel  = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
	reTag    = regexp.MustCompile(`^(issue|issuewild|iodef)$`)
	reCAAVal = regexp.MustCompile(`^[A-Za-z0-9.:/@ _=;+-]{0,200}$`)
)

const (
	MinTTL     = 60
	MaxTTL     = 604800
	MaxRecords = 500
)

// Types users may manage.
var Types = []string{"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS"}

// RRSet is a PowerDNS record set (fully-qualified name with trailing dot, contents in presentation format).
type RRSet struct {
	Name     string
	Type     string
	TTL      int
	Contents []string
}

// FQDN converts a record name relative to zone ("@", "www", "*.dev") into a fully-qualified name.
func FQDN(zone, name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || name == "@" {
		return zone + ".", nil
	}
	if strings.HasSuffix(name, ".") {
		return "", bad("record names are relative to the zone; do not end them with a dot")
	}
	labels := strings.Split(name, ".")
	for i, l := range labels {
		if l == "*" && i == 0 {
			continue
		}
		if !reLabel.MatchString(l) {
			return "", bad("invalid label %q in record name", l)
		}
	}
	full := name + "." + zone + "."
	if len(full) > 254 {
		return "", bad("record name too long")
	}
	return full, nil
}

// Host validates a hostname used as record content; a missing trailing dot is added.
func Host(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return "", bad("invalid hostname")
	}
	for _, l := range strings.Split(s, ".") {
		if !reLabel.MatchString(l) {
			return "", bad("invalid hostname %q", s)
		}
	}
	return s + ".", nil
}

func intIn(s string, lo, hi int, what string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < lo || n > hi {
		return 0, bad("%s must be %d-%d", what, lo, hi)
	}
	return n, nil
}

// Content validates and normalises record content for the type.
func Content(typ, c string) (string, error) {
	c = strings.TrimSpace(c)
	switch typ {
	case "A":
		a, err := netip.ParseAddr(c)
		if err != nil || !a.Is4() {
			return "", bad("A record needs an IPv4 address")
		}
		return a.String(), nil
	case "AAAA":
		a, err := netip.ParseAddr(c)
		if err != nil || !a.Is6() || a.Is4In6() {
			return "", bad("AAAA record needs an IPv6 address")
		}
		return a.String(), nil
	case "CNAME", "NS":
		return Host(c)
	case "MX":
		f := strings.Fields(c)
		if len(f) != 2 {
			return "", bad("MX content must be: <priority> <mail server>")
		}
		p, err := intIn(f[0], 0, 65535, "MX priority")
		if err != nil {
			return "", err
		}
		h, err := Host(f[1])
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d %s", p, h), nil
	case "SRV":
		f := strings.Fields(c)
		if len(f) != 4 {
			return "", bad("SRV content must be: <priority> <weight> <port> <target>")
		}
		var nums [3]int
		for i, w := range []string{"priority", "weight", "port"} {
			n, err := intIn(f[i], 0, 65535, "SRV "+w)
			if err != nil {
				return "", err
			}
			nums[i] = n
		}
		t := "."
		if f[3] != "." {
			var err error
			if t, err = Host(f[3]); err != nil {
				return "", err
			}
		}
		return fmt.Sprintf("%d %d %d %s", nums[0], nums[1], nums[2], t), nil
	case "CAA":
		f := strings.SplitN(c, " ", 3)
		if len(f) != 3 {
			return "", bad(`CAA content must be: <flags> <tag> "<value>"`)
		}
		flags, err := intIn(f[0], 0, 255, "CAA flags")
		if err != nil || (flags != 0 && flags != 128) {
			return "", bad("CAA flags must be 0 or 128")
		}
		if !reTag.MatchString(f[1]) {
			return "", bad("CAA tag must be issue, issuewild or iodef")
		}
		v := strings.Trim(strings.TrimSpace(f[2]), `"`)
		if !reCAAVal.MatchString(v) {
			return "", bad("CAA value contains unsupported characters")
		}
		return fmt.Sprintf(`%d %s "%s"`, flags, f[1], v), nil
	case "TXT":
		return txt(c)
	}
	return "", bad("unsupported record type %q", typ)
}

// txt returns TXT content in PowerDNS format: one or more quoted strings of at most 255 bytes.
func txt(s string) (string, error) {
	if s == "" || len(s) > 4000 {
		return "", bad("TXT content must be 1-4000 characters")
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) && len(s) >= 2 { // already quoted by the user
		s = s[1 : len(s)-1]
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", bad("TXT content may not contain control characters")
		}
	}
	var parts []string
	for len(s) > 0 {
		n := min(255, len(s))
		for n < len(s) && n > 0 && s[n]&0xC0 == 0x80 { // do not split a UTF-8 sequence
			n--
		}
		chunk := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s[:n])
		parts = append(parts, `"`+chunk+`"`)
		s = s[n:]
	}
	return strings.Join(parts, " "), nil
}

// BuildRRSets validates all records of a zone and groups them into rrsets. apex NS records and SOA are
// not accepted here (they come from the zone's nameserver settings).
func BuildRRSets(zone string, recs []proto.DNSRecord) ([]RRSet, error) {
	if len(recs) > MaxRecords {
		return nil, bad("a zone may have at most %d records", MaxRecords)
	}
	type key struct{ name, typ string }
	sets := map[key]*RRSet{}
	var order []key
	for _, r := range recs {
		typ := strings.ToUpper(r.Type)
		ok := false
		for _, t := range Types {
			ok = ok || t == typ
		}
		if !ok {
			return nil, bad("unsupported record type %q", r.Type)
		}
		if r.TTL < MinTTL || r.TTL > MaxTTL {
			return nil, bad("TTL must be %d-%d seconds", MinTTL, MaxTTL)
		}
		name, err := FQDN(zone, r.Name)
		if err != nil {
			return nil, err
		}
		if name == zone+"." && (typ == "NS" || typ == "CNAME") {
			return nil, bad("%s records at the zone apex are not allowed here", typ)
		}
		content, err := Content(typ, r.Content)
		if err != nil {
			return nil, err
		}
		k := key{name, typ}
		set := sets[k]
		if set == nil {
			set = &RRSet{Name: name, Type: typ, TTL: r.TTL}
			sets[k] = set
			order = append(order, k)
		} else if set.TTL != r.TTL {
			return nil, bad("all %s records of %s must use the same TTL", typ, strings.TrimSuffix(name, "."))
		}
		dup := false
		for _, c := range set.Contents {
			dup = dup || c == content
		}
		if !dup {
			set.Contents = append(set.Contents, content)
		}
	}
	// a CNAME owns its name exclusively; two CNAMEs on one name are invalid too
	for _, k := range order {
		if k.typ != "CNAME" {
			continue
		}
		if len(sets[k].Contents) > 1 {
			return nil, bad("%s may have only one CNAME", strings.TrimSuffix(k.name, "."))
		}
		for _, o := range order {
			if o.name == k.name && o.typ != "CNAME" {
				return nil, bad("%s has a CNAME and other records; a CNAME cannot coexist with other data", strings.TrimSuffix(k.name, "."))
			}
		}
	}
	out := make([]RRSet, 0, len(order))
	for _, k := range order {
		s := sets[k]
		sort.Strings(s.Contents)
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Type < out[j].Type
	})
	return out, nil
}

// ValidateSOA checks SOA parameters.
func ValidateSOA(s proto.DNSSOA) error {
	if _, err := Host(s.Primary); err != nil {
		return err
	}
	if _, err := Host(s.Hostmaster); err != nil {
		return err
	}
	for name, v := range map[string]int{"refresh": s.Refresh, "retry": s.Retry, "expire": s.Expire, "minimum": s.Minimum} {
		if v < 60 || v > 2419200 {
			return bad("SOA %s out of range", name)
		}
	}
	return nil
}

// Hostmaster turns an e-mail address into SOA RNAME form (user@host -> user.host.).
func Hostmaster(email string) (string, error) {
	local, host, ok := strings.Cut(strings.ToLower(email), "@")
	if !ok || local == "" || strings.Contains(local, ".") || strings.Contains(local, "\\") {
		return "", bad("hostmaster address must look like admin@example.com (no dots before the @)")
	}
	h, err := Host(local + "." + host)
	return h, err
}
