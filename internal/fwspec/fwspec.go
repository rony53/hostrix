// Package fwspec is the grammar of the server firewall, shared by the API and the agent, and the
// only place that writes nftables syntax. Everything that reaches the rule set is parsed first
// and printed again; no text of the caller is copied into it.
package fwspec

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

// Limits keep the rule set, and the request that carries it, small.
const (
	MaxRules  = 200
	MaxBlocks = 2000
	maxText   = 200
)

// Ports are the ports that differ between servers.
type Ports struct {
	SSH   []int
	Admin int
	User  int
}

type portRange struct {
	proto    string
	from, to int
}

type service struct {
	id, name string
	locked   bool
	ports    []portRange
}

func tcp(p int) portRange { return portRange{"tcp", p, p} }

func services(p Ports) []service {
	ssh := make([]portRange, 0, len(p.SSH))
	for _, n := range p.SSH {
		ssh = append(ssh, tcp(n))
	}
	return []service{
		{"ssh", "SSH and SFTP", true, ssh},
		{"admin", "Administrator panel", true, []portRange{tcp(p.Admin)}},
		{"web", "Websites", false, []portRange{tcp(80), tcp(443)}},
		{"userpanel", "Customer panel", false, []portRange{tcp(p.User)}},
		{"phpmyadmin", "phpMyAdmin", false, []portRange{tcp(2096)}},
		{"ftp", "FTP over TLS", false, []portRange{tcp(21), {"tcp", 30000, 30100}}},
		{"dns", "DNS", false, []portRange{tcp(53), {"udp", 53, 53}}},
		{"mail", "E-mail", false, []portRange{tcp(25), tcp(465), tcp(587), tcp(993), tcp(995), tcp(143), tcp(110)}},
		{"webmail", "Webmail", false, []portRange{tcp(2095)}},
	}
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{validate.ErrInvalid}, a...)...)
}

// network parses an address or CIDR into its masked form.
func network(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return p, invalid("%q is not an IP address or network", s)
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return p, invalid("%q is not an IP address or network", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if a := p.Addr(); a.Is4In6() {
		if p.Bits() < 96 {
			return p, invalid("%q is not an IP address or network", s)
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// BlockCIDR checks an address that is about to be blocked and returns it in canonical form.
// protect is the address of whoever asks; blocking it would lock them out.
func BlockCIDR(s, protect string) (string, error) {
	p, err := network(s)
	if err != nil {
		return "", err
	}
	minBits := 8
	if p.Addr().Is6() {
		minBits = 19
	}
	if p.Bits() < minBits {
		return "", invalid("%s is too large a network to block", p)
	}
	if a := p.Addr(); a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() {
		return "", invalid("%s cannot be blocked", p)
	}
	if me, err := netip.ParseAddr(protect); err == nil && p.Contains(me.Unmap().WithZone("")) {
		return "", invalid("%s includes your own address (%s)", p, protect)
	}
	return p.String(), nil
}

// Text checks a comment or reason.
func Text(s string) error {
	if len(s) > maxText || strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return invalid("text must be at most %d printable characters", maxText)
	}
	return nil
}

// Validate checks everything an administrator can edit.
func Validate(c proto.FirewallConfig) error {
	closable := map[string]bool{}
	for _, s := range services(Ports{}) {
		closable[s.id] = !s.locked
	}
	for _, id := range c.ClosedServices {
		if !closable[id] {
			return invalid("service %q cannot be closed", id)
		}
	}
	if len(c.Rules) > MaxRules {
		return invalid("at most %d rules", MaxRules)
	}
	for _, r := range c.Rules {
		if r.Action != "allow" && r.Action != "deny" {
			return invalid("action must be allow or deny")
		}
		if r.Protocol != "tcp" && r.Protocol != "udp" {
			return invalid("protocol must be tcp or udp")
		}
		if r.PortFrom < 1 || r.PortTo > 65535 || r.PortTo < r.PortFrom {
			return invalid("ports must be between 1 and 65535, lowest first")
		}
		if r.Source != "" {
			if _, err := network(r.Source); err != nil {
				return err
			}
		}
		if err := Text(r.Comment); err != nil {
			return err
		}
	}
	return nil
}

func portText(r portRange) string {
	if r.from == r.to {
		return strconv.Itoa(r.from)
	}
	return fmt.Sprintf("%d-%d", r.from, r.to)
}

// Services lists the standard services and whether they are open.
func Services(c proto.FirewallConfig, p Ports) []proto.FirewallService {
	var out []proto.FirewallService
	for _, s := range services(p) {
		byProto := map[string][]string{}
		for _, r := range s.ports {
			byProto[r.proto] = append(byProto[r.proto], portText(r))
		}
		var text []string
		for _, pr := range []string{"tcp", "udp"} {
			if l := byProto[pr]; len(l) > 0 {
				text = append(text, strings.Join(l, ", ")+"/"+pr)
			}
		}
		out = append(out, proto.FirewallService{ID: s.id, Name: s.name, Ports: strings.Join(text, " "),
			Locked: s.locked, Open: s.locked || !slices.Contains(c.ClosedServices, s.id)})
	}
	return out
}

// accept writes one accept line per protocol for a set of port ranges.
func accept(b *strings.Builder, ports []portRange) {
	for _, pr := range []string{"tcp", "udp"} {
		var l []string
		for _, r := range ports {
			if r.proto == pr {
				l = append(l, portText(r))
			}
		}
		switch len(l) {
		case 0:
		case 1:
			fmt.Fprintf(b, "\t\t%s dport %s accept\n", pr, l[0])
		default:
			fmt.Fprintf(b, "\t\t%s dport { %s } accept\n", pr, strings.Join(l, ", "))
		}
	}
}

func family(p netip.Prefix) string {
	if p.Addr().Is6() {
		return "ip6"
	}
	return "ip"
}

// Render writes the whole Hostrix table as an nft script. It replaces only that table, in one
// transaction, so the tables of other programs (Fail2ban, CrowdSec, Docker) are left alone.
// With the firewall off, blocked addresses are still dropped and nothing else is filtered.
// The configuration and blocks must have been validated.
func Render(c proto.FirewallConfig, blocks []proto.IPBlock, p Ports, now time.Time) string {
	var b strings.Builder
	b.WriteString("# Managed by Hostrix: changes made here are overwritten.\ntable inet hostrix\ndelete table inet hostrix\n")

	permanent := map[string][]string{}
	var temporary []string
	for _, bl := range blocks {
		n, err := network(bl.CIDR)
		if err != nil || (bl.Expires != 0 && bl.Expires <= now.Unix()) {
			continue
		}
		if bl.Expires == 0 {
			permanent[family(n)] = append(permanent[family(n)], n.String())
		} else {
			// the kernel stops matching at the expiry time, even if the panel is not running
			temporary = append(temporary, fmt.Sprintf("%s saddr %s meta time < %d drop", family(n), n, bl.Expires))
		}
	}
	if !c.Enabled && len(permanent) == 0 && len(temporary) == 0 {
		return b.String()
	}

	b.WriteString("table inet hostrix {\n")
	for _, s := range []struct{ name, kind, fam string }{{"block4", "ipv4_addr", "ip"}, {"block6", "ipv6_addr", "ip6"}} {
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype %s\n\t\tflags interval\n\t\tauto-merge\n", s.name, s.kind)
		if l := permanent[s.fam]; len(l) > 0 {
			fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(l, ", "))
		}
		b.WriteString("\t}\n")
	}
	policy := "accept"
	if c.Enabled {
		policy = "drop"
	}
	fmt.Fprintf(&b, "\tchain input {\n\t\ttype filter hook input priority filter; policy %s;\n\t\tiif \"lo\" accept\n", policy)
	// first, so that blocking also cuts connections that are already open
	b.WriteString("\t\tip saddr @block4 drop\n\t\tip6 saddr @block6 drop\n")
	for _, t := range temporary {
		b.WriteString("\t\t" + t + "\n")
	}
	if c.Enabled {
		b.WriteString("\t\tct state established,related accept\n\t\tct state invalid drop\n")
		b.WriteString("\t\tmeta l4proto { icmp, ipv6-icmp } accept\n")
		b.WriteString("\t\tudp dport { 68, 546 } accept\n") // address leases from the provider
		all := services(p)
		var locked []portRange
		for _, s := range all {
			if s.locked {
				locked = append(locked, s.ports...)
			}
		}
		accept(&b, locked)
		for _, r := range c.Rules {
			verdict := "accept"
			if r.Action == "deny" {
				verdict = "drop"
			}
			source := ""
			if r.Source != "" {
				n, err := network(r.Source)
				if err != nil {
					continue
				}
				source = family(n) + " saddr " + n.String() + " "
			}
			fmt.Fprintf(&b, "\t\t%s%s dport %s %s\n", source, r.Protocol, portText(portRange{r.Protocol, r.PortFrom, r.PortTo}), verdict)
		}
		for _, s := range all {
			if !s.locked && !slices.Contains(c.ClosedServices, s.id) {
				accept(&b, s.ports)
			}
		}
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}
