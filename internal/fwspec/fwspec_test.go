package fwspec

import (
	"strings"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/proto"
)

var now = time.Unix(1_800_000_000, 0)

func ports() Ports { return Ports{SSH: []int{22}, Admin: 2087, User: 2083} }

func TestRuleValidation(t *testing.T) {
	good := []proto.FirewallRule{
		{Action: "allow", Protocol: "tcp", PortFrom: 8080, PortTo: 8080},
		{Action: "deny", Protocol: "udp", PortFrom: 1000, PortTo: 2000, Source: "203.0.113.0/24", Comment: "office"},
		{Action: "allow", Protocol: "tcp", PortFrom: 3306, PortTo: 3306, Source: "2001:db8::1"},
	}
	for _, r := range good {
		if err := Validate(proto.FirewallConfig{Rules: []proto.FirewallRule{r}}); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
	bad := []proto.FirewallRule{
		{Action: "drop", Protocol: "tcp", PortFrom: 80, PortTo: 80},
		{Action: "allow", Protocol: "icmp", PortFrom: 80, PortTo: 80},
		{Action: "allow", Protocol: "tcp", PortFrom: 0, PortTo: 80},
		{Action: "allow", Protocol: "tcp", PortFrom: 90, PortTo: 80},
		{Action: "allow", Protocol: "tcp", PortFrom: 80, PortTo: 70000},
		{Action: "allow", Protocol: "tcp", PortFrom: 80, PortTo: 80, Source: "example.com"},
		{Action: "allow", Protocol: "tcp", PortFrom: 80, PortTo: 80, Source: "1.2.3.4; flush ruleset"},
		{Action: "allow", Protocol: "tcp", PortFrom: 80, PortTo: 80, Comment: "a\"\n}"},
		{Action: "allow", Protocol: "tcp", PortFrom: 80, PortTo: 80, Source: "fe80::1%eth0"},
	}
	for _, r := range bad {
		if Validate(proto.FirewallConfig{Rules: []proto.FirewallRule{r}}) == nil {
			t.Errorf("accepted %+v", r)
		}
	}
}

func TestLockedAndUnknownServicesCannotBeClosed(t *testing.T) {
	for _, id := range []string{"ssh", "admin", "nope"} {
		if Validate(proto.FirewallConfig{ClosedServices: []string{id}}) == nil {
			t.Errorf("closing %q accepted", id)
		}
	}
	if err := Validate(proto.FirewallConfig{ClosedServices: []string{"ftp", "mail"}}); err != nil {
		t.Error(err)
	}
}

func TestBlockAddress(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7": "203.0.113.7/32", "203.0.113.77/24": "203.0.113.0/24",
		"2001:db8::5": "2001:db8::5/128", "::ffff:203.0.113.7": "203.0.113.7/32",
	} {
		got, err := BlockCIDR(in, "")
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "host", "0.0.0.0/0", "10.0.0.0/4", "::/0", "2000::/3", "127.0.0.1", "::1", "0.0.0.0", "224.0.0.1"} {
		if got, err := BlockCIDR(in, ""); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestOwnAddressCannotBeBlocked(t *testing.T) {
	for _, in := range []string{"198.51.100.9", "198.51.100.0/24"} {
		if _, err := BlockCIDR(in, "198.51.100.9"); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
	if _, err := BlockCIDR("198.51.101.9", "198.51.100.9"); err != nil {
		t.Error(err)
	}
}

func index(t *testing.T, s, sub string) int {
	t.Helper()
	i := strings.Index(s, sub)
	if i < 0 {
		t.Fatalf("missing %q in:\n%s", sub, s)
	}
	return i
}

func TestRenderEnabled(t *testing.T) {
	out := Render(proto.FirewallConfig{Enabled: true, ClosedServices: []string{"ftp"}, Rules: []proto.FirewallRule{
		{Action: "deny", Protocol: "tcp", PortFrom: 80, PortTo: 80, Source: "203.0.113.0/24"},
		{Action: "allow", Protocol: "udp", PortFrom: 5000, PortTo: 5010},
		{Action: "allow", Protocol: "tcp", PortFrom: 3306, PortTo: 3306, Source: "2001:db8::1"},
	}}, []proto.IPBlock{{CIDR: "192.0.2.1/32"}, {CIDR: "2001:db8:bad::/48"}}, ports(), now)

	index(t, out, "policy drop")
	if strings.Contains(out, "flush ruleset") {
		t.Fatal("other tables must be left alone")
	}
	blocked := index(t, out, "ip saddr @block4 drop")
	locked := index(t, out, "tcp dport { 22, 2087 } accept")
	deny := index(t, out, "ip saddr 203.0.113.0/24 tcp dport 80 drop")
	web := index(t, out, "tcp dport { 80, 443 } accept")
	// blocked addresses lose everything; SSH and the panel cannot be closed by a rule; rules beat services
	if !(blocked < locked && locked < deny && deny < web) {
		t.Errorf("order wrong:\n%s", out)
	}
	index(t, out, "udp dport 5000-5010 accept")
	index(t, out, "ip6 saddr 2001:db8::1/128 tcp dport 3306 accept")
	index(t, out, "elements = { 192.0.2.1/32 }")
	index(t, out, "elements = { 2001:db8:bad::/48 }")
	if strings.Contains(out, "30000-30100") {
		t.Error("closed FTP service is still open")
	}
}

func TestRenderTemporaryBlocks(t *testing.T) {
	out := Render(proto.FirewallConfig{Enabled: true}, []proto.IPBlock{
		{CIDR: "192.0.2.5/32", Expires: now.Unix() + 600},
		{CIDR: "192.0.2.6/32", Expires: now.Unix() - 1},
	}, ports(), now)
	index(t, out, "ip saddr 192.0.2.5/32 meta time < 1800000600 drop")
	if strings.Contains(out, "192.0.2.6") {
		t.Error("expired block rendered")
	}
}

func TestRenderDisabled(t *testing.T) {
	// off and nothing blocked: only remove our table
	out := Render(proto.FirewallConfig{}, nil, ports(), now)
	if strings.Contains(out, "chain") {
		t.Errorf("expected removal only:\n%s", out)
	}
	index(t, out, "delete table inet hostrix")
	// off, but addresses are blocked: block them, filter nothing else
	out = Render(proto.FirewallConfig{}, []proto.IPBlock{{CIDR: "192.0.2.1/32"}}, ports(), now)
	index(t, out, "policy accept")
	index(t, out, "ip saddr @block4 drop")
	if strings.Contains(out, "policy drop") || strings.Contains(out, "dport") {
		t.Errorf("filtering while off:\n%s", out)
	}
}

func TestServices(t *testing.T) {
	list := Services(proto.FirewallConfig{ClosedServices: []string{"dns"}}, Ports{SSH: []int{22, 2222}, Admin: 2087, User: 2083})
	got := map[string]proto.FirewallService{}
	for _, s := range list {
		got[s.ID] = s
	}
	if s := got["ssh"]; !s.Locked || !s.Open || s.Ports != "22, 2222/tcp" {
		t.Errorf("ssh: %+v", s)
	}
	if s := got["dns"]; s.Locked || s.Open {
		t.Errorf("dns: %+v", s)
	}
}
