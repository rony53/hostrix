package install

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"testing"

	"github.com/hostrix/hostrix/db"
	"github.com/hostrix/hostrix/internal/store"
)

func TestDNSDefaults(t *testing.T) {
	ips := []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("192.168.0.192")}
	got, err := dnsDefaults("Ubuntu", ips)
	if err != nil || got["dns.ip"] != "192.168.0.192" || got["dns.ns1"] != "ns1.ubuntu.local" || got["dns.hostmaster"] != "admin@ubuntu.local" || got["dns.enabled"] != "1" {
		t.Errorf("short hostname: %v %v", got, err)
	}
	got, err = dnsDefaults("panel.example.com.", ips)
	if err != nil || got["dns.ns1"] != "ns1.panel.example.com" {
		t.Errorf("fqdn: %v %v", got, err)
	}
	if _, err := dnsDefaults("host", []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("2001:db8::1")}); err == nil {
		t.Error("no usable IPv4 must be an error")
	}
	if _, err := dnsDefaults("bad host!", ips); err == nil {
		t.Error("invalid hostname accepted")
	}
}

func TestEnableDNSKeepsAdminChoices(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx, db.Panel, "migrations"); err != nil {
		t.Fatal(err)
	}
	ips := []net.IP{net.ParseIP("203.0.113.7")}
	in := &installer{Options: Options{Out: io.Discard}, host: "panel.example.com"}

	in.NoDNS = true
	if err := in.enableDNS(ctx, st, ips); err != nil || st.GetSetting(ctx, "dns.enabled", "0") != "0" {
		t.Fatalf("--no-dns: %v", err)
	}
	in.NoDNS = false
	if err := in.enableDNS(ctx, st, ips); err != nil || st.GetSetting(ctx, "dns.enabled", "0") != "1" || st.GetSetting(ctx, "dns.ip", "") != "203.0.113.7" {
		t.Fatalf("first install: %v", err)
	}
	_ = st.SetSetting(ctx, "dns.enabled", "0")
	_ = st.SetSetting(ctx, "dns.ns1", "ns1.mine.example")
	if err := in.enableDNS(ctx, st, ips); err != nil || st.GetSetting(ctx, "dns.enabled", "1") != "0" || st.GetSetting(ctx, "dns.ns1", "") != "ns1.mine.example" {
		t.Errorf("reinstall overwrote the administrator's settings: %v", err)
	}
}
