package dnsspec

import (
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func rec(name, typ, content string) proto.DNSRecord {
	return proto.DNSRecord{Name: name, Type: typ, TTL: 3600, Content: content}
}

func TestContent(t *testing.T) {
	good := map[[2]string]string{
		{"A", "203.0.113.7"}:                 "203.0.113.7",
		{"AAAA", "2001:DB8::1"}:              "2001:db8::1",
		{"CNAME", "Target.Example.com"}:      "target.example.com.",
		{"MX", "10 mail.example.com"}:        "10 mail.example.com.",
		{"SRV", "0 5 5060 sip.example.com."}: "0 5 5060 sip.example.com.",
		{"SRV", "0 0 0 ."}:                   "0 0 0 .",
		{"CAA", `0 issue "letsencrypt.org"`}: `0 issue "letsencrypt.org"`,
		{"CAA", `0 issue letsencrypt.org`}:   `0 issue "letsencrypt.org"`,
		{"TXT", "v=spf1 a mx ~all"}:          `"v=spf1 a mx ~all"`,
		{"TXT", `"already quoted"`}:          `"already quoted"`,
		{"TXT", `say "hi" \ there`}:          `"say \"hi\" \\ there"`,
		{"NS", "ns1.example.net"}:            "ns1.example.net.",
	}
	for in, want := range good {
		got, err := Content(in[0], in[1])
		if err != nil || got != want {
			t.Errorf("%v => %q,%v want %q", in, got, err, want)
		}
	}
	bad := [][2]string{
		{"A", "2001:db8::1"}, {"A", "300.1.1.1"}, {"A", "1.2.3.4 evil"}, {"AAAA", "1.2.3.4"}, {"AAAA", "::ffff:1.2.3.4"},
		{"CNAME", "bad host"}, {"CNAME", ""}, {"CNAME", "a..b"}, {"MX", "mail.example.com"}, {"MX", "99999 m.example.com"}, {"MX", "10 a b"},
		{"SRV", "1 2 3"}, {"SRV", "1 2 99999 x.example.com"}, {"CAA", "0 evil x"}, {"CAA", `128x issue "a"`}, {"CAA", `1 issue "a"`},
		{"CAA", `0 issue "a\"; evil"`}, {"TXT", ""}, {"TXT", "line1\nline2"}, {"TXT", strings.Repeat("a", 4001)}, {"SOA", "x"}, {"PTR", "x"},
	}
	for _, in := range bad {
		if got, err := Content(in[0], in[1]); err == nil {
			t.Errorf("%v accepted as %q", in, got)
		}
	}
}

func TestTXTChunking(t *testing.T) {
	got, err := Content("TXT", strings.Repeat("a", 600))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(got, `" "`)
	if len(parts) != 3 || len(parts[0]) != 256 { // leading quote + 255
		t.Errorf("chunks: %d first=%d", len(parts), len(parts[0]))
	}
	// multi-byte characters are never split
	u := strings.Repeat("é", 200) // 400 bytes
	got, _ = Content("TXT", u)
	for _, p := range strings.Split(strings.Trim(got, `"`), `" "`) {
		if strings.ContainsRune(p, '�') {
			t.Error("UTF-8 sequence was split")
		}
	}
}

func TestFQDN(t *testing.T) {
	for in, want := range map[string]string{"@": "example.com.", "": "example.com.", "www": "www.example.com.", "WWW.Dev": "www.dev.example.com.", "*": "*.example.com.", "*.dev": "*.dev.example.com.", "_dmarc": "_dmarc.example.com."} {
		if got, err := FQDN("example.com", in); err != nil || got != want {
			t.Errorf("%q => %q,%v want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"www.", "a b", "a..b", "x*", "a.*.b", "a;b", "a\nb", "-a", "ex/ample", strings.Repeat("a", 64)} {
		if _, err := FQDN("example.com", in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestBuildRRSets(t *testing.T) {
	sets, err := BuildRRSets("example.com", []proto.DNSRecord{
		rec("@", "A", "203.0.113.7"), rec("@", "A", "203.0.113.8"), rec("@", "A", "203.0.113.8"), rec("www", "CNAME", "example.com"),
		rec("@", "MX", "10 mail.example.com"), rec("@", "TXT", "v=spf1 a mx ~all"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sets) != 4 {
		t.Fatalf("sets: %+v", sets)
	}
	for _, s := range sets {
		if s.Type == "A" && (len(s.Contents) != 2 || s.Contents[0] != "203.0.113.7") {
			t.Errorf("A set (dedup/sort): %+v", s)
		}
	}
	bads := map[string][]proto.DNSRecord{
		"cname + other":   {rec("www", "CNAME", "a.example.net"), rec("www", "A", "1.2.3.4")},
		"two cnames":      {rec("www", "CNAME", "a.example.net"), rec("www", "CNAME", "b.example.net")},
		"apex cname":      {rec("@", "CNAME", "a.example.net")},
		"apex ns":         {rec("@", "NS", "ns.example.net")},
		"mixed ttl":       {rec("@", "A", "1.2.3.4"), {Name: "@", Type: "A", TTL: 300, Content: "1.2.3.5"}},
		"ttl too low":     {{Name: "@", Type: "A", TTL: 5, Content: "1.2.3.4"}},
		"ttl too high":    {{Name: "@", Type: "A", TTL: 99999999, Content: "1.2.3.4"}},
		"soa not allowed": {rec("@", "SOA", "x")},
		"unknown type":    {rec("@", "PTR", "x.example.com")},
		"bad name":        {rec("a b", "A", "1.2.3.4")},
		"bad content":     {rec("@", "A", "nope")},
	}
	for name, recs := range bads {
		if _, err := BuildRRSets("example.com", recs); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := BuildRRSets("example.com", []proto.DNSRecord{rec("sub", "NS", "ns1.other.net")}); err != nil {
		t.Errorf("delegation NS rejected: %v", err)
	}
	many := make([]proto.DNSRecord, MaxRecords+1)
	for i := range many {
		many[i] = rec("h"+strings.Repeat("a", i%5), "TXT", "x")
	}
	if _, err := BuildRRSets("example.com", many); err == nil {
		t.Error("record limit not enforced")
	}
}

func TestSOAAndHostmaster(t *testing.T) {
	if h, err := Hostmaster("Admin@Example.com"); err != nil || h != "admin.example.com." {
		t.Errorf("%q %v", h, err)
	}
	for _, in := range []string{"a.b@example.com", "nope", "@x.com", `a\b@x.com`} {
		if _, err := Hostmaster(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	ok := proto.DNSSOA{Primary: "ns1.example.com", Hostmaster: "admin.example.com", Refresh: 10800, Retry: 3600, Expire: 604800, Minimum: 3600}
	if ValidateSOA(ok) != nil {
		t.Error("valid SOA rejected")
	}
	ok.Retry = 1
	if ValidateSOA(ok) == nil {
		t.Error("tiny retry accepted")
	}
}
