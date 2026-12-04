package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

const namesPath = "/api/v1/server/names"

func names(host, ns1, ns2 string) map[string]string {
	return map[string]string{"hostname": host, "ns1": ns1, "ns2": ns2}
}

func (w *webFix) putNames(body map[string]string, s *sess) resp {
	return w.req(w.admin, "PUT", namesPath, body, s, nil)
}

func (w *webFix) setting(k string) string { return w.st.GetSetting(context.Background(), k, "") }

// nameRecords lists the panel-managed address records of a domain's zone as "label type content".
func (w *webFix) nameRecords(t *testing.T, zone string) string {
	t.Helper()
	rows, err := w.st.DB.Query(`SELECT r.name||' '||r.type||' '||r.content FROM dns_records r JOIN dns_zones z ON z.id=r.zone_id
		WHERE z.name=? AND r.system_tag='server.name' AND r.managed_by='system' ORDER BY 1`, zone)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func (w *webFix) lastZone(t *testing.T, name string) proto.DNSZoneSpec {
	t.Helper()
	for i := len(w.agent.zones) - 1; i >= 0; i-- {
		if w.agent.zones[i].Name == name {
			return w.agent.zones[i]
		}
	}
	t.Fatalf("zone %s was never published", name)
	return proto.DNSZoneSpec{}
}

func TestServerNamesAreForSignedInAdministratorsOnly(t *testing.T) {
	w := newWebFix(t)
	w.agent.hostname = "ubuntu"
	good := names("server.example.com", "ns1.example.com", "ns2.example.com")
	refused := func(who string, s *sess, hdr map[string]string) {
		t.Helper()
		for _, m := range []string{"GET", "PUT"} {
			if r := w.req(w.admin, m, namesPath, good, s, hdr); r.Code != 401 && r.Code != 403 {
				t.Errorf("%s %s: %d %s", who, m, r.Code, r.Body.String())
			}
		}
	}
	refused("customer", w.sc, nil)
	w.mkUser("rita", "reseller", nil, nil, false)
	refused("reseller", w.login(w.admin, "rita", "passw0rd-rita"), nil)
	refused("nobody", nil, nil)
	tok := w.req(w.admin, "POST", "/api/v1/auth/tokens", map[string]any{"name": "ci", "scopes": []string{"read", "write"}}, w.sa, nil)
	raw, _ := tok.json()["token"].(string)
	if raw == "" {
		t.Fatalf("token: %d %s", tok.Code, tok.Body.String())
	}
	refused("API token", nil, map[string]string{"Authorization": "Bearer " + raw})
	if _, err := w.st.DB.Exec(`UPDATE sessions SET impersonator_id=? WHERE user_id=?`, w.alice.ID, w.boss.ID); err != nil {
		t.Fatal(err)
	}
	refused("impersonated session", w.sa, nil)
	if w.agent.count("server.hostname") != 0 || w.setting("dns.ns1") != "" {
		t.Errorf("a refused request had an effect: %v", w.agent.calls)
	}
}

func TestServerNamesValidation(t *testing.T) {
	w := newWebFix(t)
	w.agent.hostname = "ubuntu"
	for _, bad := range []map[string]string{
		names("server.example.com", "", ""),
		names("server.example.com", "ns1", ""),
		names("server.example.com", "ns 1.example.com", ""),
		names("server.example.com", "203.0.113.7", ""),
		names("server.example.com", "ns1.example.com", "NS1.example.com."),
		names("server.example.com", "ns1.example.com", "x_y.example.com"),
		names("server", "ns1.example.com", ""),
		names("", "ns1.example.com", ""),
		names(strings.Repeat("a", 60)+".example.com", "ns1.example.com", ""),
	} {
		if r := w.putNames(bad, w.sa); r.Code != 422 {
			t.Errorf("%v: %d %s", bad, r.Code, r.Body.String())
		}
	}
	if w.agent.count(proto.ActHostnameSet) != 0 || w.setting("dns.ns1") != "" {
		t.Errorf("invalid input had an effect: %v", w.agent.calls)
	}
}

func TestServerNamesSave(t *testing.T) {
	w := newWebFix(t)
	w.agent.hostname = "ubuntu"
	r := w.req(w.admin, "GET", namesPath, nil, w.sa, nil)
	if r.Code != 200 || r.json()["hostname"] != "ubuntu" || r.json()["ns1"] != "" || r.json()["dns_enabled"] != false {
		t.Fatalf("get: %d %s", r.Code, r.Body.String())
	}
	// DNS hosting off: names are saved, zones are not touched
	r = w.putNames(names(" Server.Example.COM. ", "NS1.example.com", ""), w.sa)
	if r.Code != 200 || r.json()["hostname"] != "server.example.com" || r.json()["ns1"] != "ns1.example.com" || len(r.json()["warnings"].([]any)) == 0 {
		t.Fatalf("put: %d %s", r.Code, r.Body.String())
	}
	if w.agent.count(`server.hostname.set {"name":"server.example.com"}`) != 1 {
		t.Errorf("calls: %v", w.agent.calls)
	}
	if w.setting("panel.hostname") != "server.example.com" || w.setting("dns.ns1") != "ns1.example.com" {
		t.Error("not saved")
	}
	if n, text := w.auditRows(t, "server.names"); n != 1 || !strings.Contains(text, "success") {
		t.Errorf("audit: %d %s", n, text)
	}
	// the same host name again is not sent to the system a second time
	if r := w.putNames(names("server.example.com", "ns1.example.com", "ns2.example.com"), w.sa); r.Code != 200 {
		t.Fatalf("again: %d %s", r.Code, r.Body.String())
	}
	if w.agent.count(proto.ActHostnameSet) != 1 {
		t.Errorf("calls: %v", w.agent.calls)
	}
}

func TestServerNamesKeepAShortHostname(t *testing.T) {
	w := newWebFix(t)
	w.agent.hostname = "ubuntu"
	if r := w.putNames(names("ubuntu", "ns1.example.com", ""), w.sa); r.Code != 200 {
		t.Fatalf("put: %d %s", r.Code, r.Body.String())
	}
	if w.agent.count(proto.ActHostnameSet) != 0 || w.setting("panel.hostname") != "" || w.setting("dns.ns1") != "ns1.example.com" {
		t.Errorf("calls: %v", w.agent.calls)
	}
}

func TestServerNamesNothingSavedWhenTheHostnameFails(t *testing.T) {
	w := newWebFix(t)
	w.agent.hostname = "ubuntu"
	w.agent.failOn = proto.ActHostnameSet
	if r := w.putNames(names("server.example.com", "ns1.example.com", ""), w.sa); r.Code != 502 {
		t.Fatalf("put: %d %s", r.Code, r.Body.String())
	}
	if w.setting("dns.ns1") != "" || w.setting("panel.hostname") != "" {
		t.Error("saved although the host name could not be changed")
	}
}

func TestServerNamesUpdateZonesAndAddresses(t *testing.T) {
	w := newWebFix(t)
	w.agent.hostname = "ubuntu"
	w.enableDNS(t)
	_ = w.st.SetSetting(context.Background(), "dns.ip6", "2001:db8::7")
	if d := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""); d.Code != 201 {
		t.Fatalf("domain: %d %s", d.Code, d.Body.String())
	}
	r := w.putNames(names("server.example.com", "ns1.example.com", "ns2.example.com"), w.sa)
	if r.Code != 200 || len(r.json()["warnings"].([]any)) != 0 {
		t.Fatalf("put: %d %s", r.Code, r.Body.String())
	}
	z := w.lastZone(t, "example.com")
	if fmt.Sprint(z.Nameservers) != "[ns1.example.com ns2.example.com]" || z.SOA.Primary != "ns1.example.com" {
		t.Errorf("zone not re-published: %v %+v", z.Nameservers, z.SOA)
	}
	want := "ns1 A 203.0.113.7, ns1 AAAA 2001:db8::7, ns2 A 203.0.113.7, ns2 AAAA 2001:db8::7, server A 203.0.113.7, server AAAA 2001:db8::7"
	if got := w.nameRecords(t, "example.com"); got != want {
		t.Errorf("records: %s", got)
	}
	published := fmt.Sprint(z.Records)
	if !strings.Contains(published, "ns2") {
		t.Errorf("records not published: %s", published)
	}

	// renaming removes the old records; a name outside the hosted zones is reported
	r = w.putNames(names("server.example.com", "dns.example.com", "ns2.elsewhere.net"), w.sa)
	if r.Code != 200 || !strings.Contains(r.Body.String(), "ns2.elsewhere.net") {
		t.Fatalf("rename: %d %s", r.Code, r.Body.String())
	}
	want = "dns A 203.0.113.7, dns AAAA 2001:db8::7, server A 203.0.113.7, server AAAA 2001:db8::7"
	if got := w.nameRecords(t, "example.com"); got != want {
		t.Errorf("records after rename: %s", got)
	}
}

func TestServerNamesLeaveExistingRecordsAlone(t *testing.T) {
	w := newWebFix(t)
	w.agent.hostname = "ubuntu"
	w.enableDNS(t)
	if d := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""); d.Code != 201 {
		t.Fatalf("domain: %d %s", d.Code, d.Body.String())
	}
	var zid int64
	if err := w.st.DB.QueryRow(`SELECT id FROM dns_zones WHERE name='example.com'`).Scan(&zid); err != nil {
		t.Fatal(err)
	}
	for _, rec := range []map[string]any{{"name": "ns1", "type": "A", "content": "198.51.100.9", "ttl": 300}, {"name": "ns2", "type": "CNAME", "content": "other.example.net"}} {
		if r := w.req(w.admin, "POST", fmt.Sprintf("/api/v1/dns/zones/%d/records", zid), rec, w.sc, nil); r.Code != 201 {
			t.Fatalf("record: %d %s", r.Code, r.Body.String())
		}
	}
	// "www" is a CNAME from the default template and the apex already has the server's address
	r := w.putNames(names("example.com", "ns1.example.com", "ns2.example.com"), w.sa)
	if r.Code != 200 {
		t.Fatalf("put: %d %s", r.Code, r.Body.String())
	}
	if got := w.nameRecords(t, "example.com"); got != "" {
		t.Errorf("records added over existing ones: %s", got)
	}
	warn := fmt.Sprint(r.json()["warnings"])
	if !strings.Contains(warn, "ns1.example.com") || !strings.Contains(warn, "198.51.100.9") || !strings.Contains(warn, "ns2.example.com") || strings.Contains(warn, " example.com:") {
		t.Errorf("warnings: %s", warn)
	}
	var status string
	_ = w.st.DB.QueryRow(`SELECT status FROM dns_zones WHERE id=?`, zid).Scan(&status)
	if status != "active" {
		t.Errorf("zone broken: %s", status)
	}
}

func TestServerNamesRecordsInALaterZone(t *testing.T) {
	w := newWebFix(t)
	w.agent.hostname = "ubuntu"
	w.enableDNS(t)
	if r := w.putNames(names("ubuntu", "ns1.example.com", "ns2.example.com"), w.sa); r.Code != 200 {
		t.Fatalf("put: %d %s", r.Code, r.Body.String())
	}
	if d := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""); d.Code != 201 {
		t.Fatalf("domain: %d %s", d.Code, d.Body.String())
	}
	if got := w.nameRecords(t, "example.com"); got != "ns1 A 203.0.113.7, ns2 A 203.0.113.7" {
		t.Errorf("records: %s", got)
	}
	if got := fmt.Sprint(w.lastZone(t, "example.com").Records); !strings.Contains(got, "ns2") {
		t.Errorf("not published: %s", got)
	}
}

// the older form on the DNS page changes the same values, so it updates zones in the same way
func TestDNSSettingsFormAlsoUpdatesZones(t *testing.T) {
	w := newWebFix(t)
	w.enableDNS(t)
	if d := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""); d.Code != 201 {
		t.Fatalf("domain: %d %s", d.Code, d.Body.String())
	}
	if r := w.req(w.admin, "PUT", "/api/v1/server/settings", map[string]any{"settings": map[string]string{"dns.ns1": "ns1.example.com"}}, w.sa, nil); r.Code != 200 {
		t.Fatalf("settings: %d %s", r.Code, r.Body.String())
	}
	if z := w.lastZone(t, "example.com"); z.SOA.Primary != "ns1.example.com" {
		t.Errorf("zone: %+v", z.SOA)
	}
	if got := w.nameRecords(t, "example.com"); got != "ns1 A 203.0.113.7" {
		t.Errorf("records: %s", got)
	}
	before := len(w.agent.zones)
	w.req(w.admin, "PUT", "/api/v1/server/settings", map[string]any{"settings": map[string]string{"dns.ns1": "ns1.example.com", "acme.email": "a@example.com"}}, w.sa, nil)
	if len(w.agent.zones) != before {
		t.Error("zones re-published although nothing about DNS changed")
	}
}
