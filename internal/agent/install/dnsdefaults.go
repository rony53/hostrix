package install

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/hostrix/hostrix/internal/dnsspec"
	"github.com/hostrix/hostrix/internal/store"
)

// dnsDefaults derives working DNS hosting settings from the server's hostname and addresses, so
// that adding a domain creates its zone without any further setup. A hostname without a dot
// ("ubuntu") gets the .local suffix; the administrator replaces the placeholders with real
// nameservers on the DNS page.
func dnsDefaults(host string, ips []net.IP) (map[string]string, error) {
	var ip4 string
	for _, ip := range ips {
		if v := ip.To4(); v != nil && v.IsGlobalUnicast() && !v.IsLoopback() {
			ip4 = v.String()
			break
		}
	}
	if ip4 == "" {
		return nil, fmt.Errorf("no IPv4 address found")
	}
	base := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if !strings.Contains(base, ".") {
		base += ".local"
	}
	ns1, hostmaster := "ns1."+base, "admin@"+base
	if _, err := dnsspec.Host(ns1); err != nil {
		return nil, err
	}
	if _, err := dnsspec.Hostmaster(hostmaster); err != nil {
		return nil, err
	}
	return map[string]string{"dns.ip": ip4, "dns.ns1": ns1, "dns.hostmaster": hostmaster, "dns.enabled": "1"}, nil
}

// enableDNS turns DNS hosting on unless it has been configured before: settings an
// administrator saved (including "disabled") survive a reinstall.
func (in *installer) enableDNS(ctx context.Context, st *store.Store, ips []net.IP) error {
	if in.NoDNS {
		in.p("      DNS hosting left disabled (--no-dns)")
		return nil
	}
	if st.GetSetting(ctx, "dns.ip", "") != "" {
		in.p("      DNS settings already configured; leaving them unchanged")
		return nil
	}
	set, err := dnsDefaults(in.host, ips)
	if err != nil {
		in.p("      DNS hosting not enabled automatically: %v (set it up on the DNS page)", err)
		return nil
	}
	// dns.enabled is written last: a partial write must not leave DNS on with missing values
	for _, k := range []string{"dns.ip", "dns.ns1", "dns.hostmaster", "dns.enabled"} {
		if err := st.SetSetting(ctx, k, set[k]); err != nil {
			return err
		}
	}
	in.p("      DNS hosting enabled: %s, nameserver %s (change these on the DNS page)", set["dns.ip"], set["dns.ns1"])
	return nil
}
