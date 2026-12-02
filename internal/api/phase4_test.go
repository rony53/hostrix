package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
)

func edPubKey(t *testing.T) string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " laptop"
}

func (w *webFix) enableDNS(t *testing.T) {
	for k, v := range map[string]string{"dns.enabled": "1", "dns.ip": "203.0.113.7", "dns.ns1": "ns1.panel.test", "dns.hostmaster": "admin@panel.test"} {
		if err := w.st.SetSetting(context.Background(), k, v); err != nil {
			t.Fatal(err)
		}
	}
}

// ---------------------------------------------------------------- databases

func TestDatabasesCreateQuotaAndIsolation(t *testing.T) {
	w := newWebFix(t)
	_, _ = w.st.DB.Exec(`UPDATE packages SET max_databases=2 WHERE id=?`, w.pkg.ID)
	for _, n := range []string{"shop", "alice_blog"} { // suffix or full name both accepted
		if r := w.req(w.admin, "POST", "/api/v1/databases", map[string]string{"name": n}, w.sc, nil); r.Code != 201 {
			t.Fatalf("create %s: %d %s", n, r.Code, r.Body.String())
		}
	}
	if w.agent.count(`db.create {"owner":{"username":"alice","uid":10000,"gid":10000},"name":"alice_shop"}`) != 1 {
		t.Errorf("calls: %v", w.agent.calls)
	}
	if r := w.req(w.admin, "POST", "/api/v1/databases", map[string]string{"name": "third"}, w.sc, nil); r.Code != 403 {
		t.Errorf("quota: %d", r.Code)
	}
	before := w.agent.count("db.create")
	for _, bad := range []string{"x`; DROP DATABASE mysql;--", "bobby_shop", "a b", "A", "", "../x", "x'"} {
		if r := w.req(w.admin, "POST", "/api/v1/databases", map[string]string{"name": bad}, w.sc, nil); r.Code != 422 && r.Code != 403 {
			t.Errorf("%q: %d", bad, r.Code)
		}
	}
	if w.agent.count("db.create") != before {
		t.Error("invalid names reached the agent")
	}
	_, _ = w.st.DB.Exec(`UPDATE packages SET max_databases=0 WHERE id=?`, w.pkg.ID)
	if r := w.req(w.admin, "POST", "/api/v1/databases", map[string]string{"name": "shop"}, w.sc, nil); r.Code != 409 {
		t.Errorf("duplicate: %d", r.Code)
	}
	w.agent.failOn = proto.ActDBCreate
	if r := w.req(w.admin, "POST", "/api/v1/databases", map[string]string{"name": "failing"}, w.sc, nil); r.Code != 502 {
		t.Errorf("agent failure: %d", r.Code)
	}
	w.agent.failOn = ""
	if dbs, _ := w.st.ListDatabases(context.Background(), w.alice.ID); len(dbs) != 2 {
		t.Errorf("rows after failed create: %d", len(dbs))
	}

	// another customer sees and touches nothing of alice's
	w.mkUser("bobby", "user", &w.boss.ID, &w.pkg.ID, true)
	sb := w.login(w.admin, "bobby", "passw0rd-bobby")
	list := w.req(w.admin, "GET", "/api/v1/databases", nil, sb, nil).json()
	if len(list["databases"].([]any)) != 0 {
		t.Error("bobby sees alice's databases")
	}
	alice := w.req(w.admin, "GET", "/api/v1/databases", nil, w.sc, nil).json()
	id := fmt.Sprint(int64(alice["databases"].([]any)[0].(map[string]any)["id"].(float64)))
	for _, tc := range []struct{ m, p string }{{"DELETE", "/api/v1/databases/" + id}, {"POST", "/api/v1/databases/" + id + "/optimize"}, {"POST", "/api/v1/databases/" + id + "/export"}, {"POST", "/api/v1/databases/" + id + "/import"}} {
		if r := w.req(w.admin, tc.m, tc.p, map[string]string{"path": "x.sql"}, sb, nil); r.Code != 404 {
			t.Errorf("bobby %s %s = %d", tc.m, tc.p, r.Code)
		}
	}
	if alice["prefix"] != "alice_" || alice["databases"].([]any)[0].(map[string]any)["size_bytes"].(float64) != 2048 {
		t.Errorf("list: %v", alice)
	}
}

func TestDBUsersGrantsAndRemoteHosts(t *testing.T) {
	w := newWebFix(t)
	w.req(w.admin, "POST", "/api/v1/databases", map[string]string{"name": "shop"}, w.sc, nil)
	w.req(w.admin, "POST", "/api/v1/databases", map[string]string{"name": "blog"}, w.sc, nil)
	dbs := w.req(w.admin, "GET", "/api/v1/databases", nil, w.sc, nil).json()["databases"].([]any)
	shopID := int64(dbs[1].(map[string]any)["id"].(float64)) // sorted: alice_blog, alice_shop
	blogID := int64(dbs[0].(map[string]any)["id"].(float64))

	if r := w.req(w.admin, "POST", "/api/v1/db-users", map[string]string{"name": "app", "password": "short"}, w.sc, nil); r.Code != 422 {
		t.Errorf("weak password: %d", r.Code)
	}
	r := w.req(w.admin, "POST", "/api/v1/db-users", map[string]string{"name": "app", "password": "a-long-db-password-1"}, w.sc, nil)
	if r.Code != 201 {
		t.Fatalf("create user: %d %s", r.Code, r.Body.String())
	}
	if strings.Contains(r.Body.String(), "a-long-db-password-1") || strings.Contains(r.Body.String(), "*") {
		t.Error("response leaks the password or its hash")
	}
	// the agent receives only the native hash, never the password
	var apply string
	for _, c := range w.agent.calls {
		if strings.HasPrefix(c, "dbuser.apply") {
			apply = c
		}
	}
	if strings.Contains(apply, "a-long-db-password-1") || !strings.Contains(apply, `"hash":"*`) || !strings.Contains(apply, `"hosts":["localhost"]`) {
		t.Errorf("apply call: %s", apply)
	}
	uid := fmt.Sprint(int64(r.json()["user"].(map[string]any)["id"].(float64)))

	g := func(dbID int64, privs ...string) map[string]any {
		return map[string]any{"database_id": dbID, "privileges": privs}
	}
	if r := w.req(w.admin, "PUT", "/api/v1/db-users/"+uid+"/grants", map[string]any{"grants": []any{g(shopID, "select", "INSERT"), g(blogID, "ALL")}}, w.sc, nil); r.Code != 200 {
		t.Fatalf("grants: %d %s", r.Code, r.Body.String())
	}
	var granted string
	for _, c := range w.agent.calls {
		if strings.HasPrefix(c, "db.grants") {
			granted = c
		}
	}
	if !strings.Contains(granted, `"database":"alice_shop","privileges":["SELECT","INSERT"]`) || !strings.Contains(granted, `"database":"alice_blog","privileges":["ALL"]`) {
		t.Errorf("grants call: %s", granted)
	}
	for name, body := range map[string]any{
		"GRANT OPTION":  map[string]any{"grants": []any{g(shopID, "GRANT OPTION")}},
		"FILE":          map[string]any{"grants": []any{g(shopID, "FILE")}},
		"foreign db id": map[string]any{"grants": []any{g(9999, "SELECT")}},
		"injection":     map[string]any{"grants": []any{g(shopID, "SELECT ON *.* TO root@'%'")}},
	} {
		n := w.agent.count("db.grants")
		if r := w.req(w.admin, "PUT", "/api/v1/db-users/"+uid+"/grants", body, w.sc, nil); r.Code != 422 {
			t.Errorf("%s: %d", name, r.Code)
		}
		if w.agent.count("db.grants") != n {
			t.Errorf("%s reached the agent", name)
		}
	}
	// grants for another tenant's database are impossible
	bob := w.mkUser("bobby", "user", &w.boss.ID, &w.pkg.ID, true)
	foreign, _ := w.st.CreateDatabase(context.Background(), bob.ID, "bobby_secret")
	if r := w.req(w.admin, "PUT", "/api/v1/db-users/"+uid+"/grants", map[string]any{"grants": []any{g(foreign.ID, "ALL")}}, w.sc, nil); r.Code != 422 {
		t.Errorf("cross-tenant grant: %d", r.Code)
	}

	// remote hosts: validation, MariaDB host pattern, re-apply with hosts, warning while the server listens locally
	for _, bad := range []string{"0.0.0.0/0", "%", "evil.example.com", "1.2.3.4'--", "2001:db8::/32"} {
		if r := w.req(w.admin, "POST", "/api/v1/db-remote-hosts", map[string]string{"cidr": bad}, w.sc, nil); r.Code != 422 {
			t.Errorf("remote %q: %d", bad, r.Code)
		}
	}
	rr := w.req(w.admin, "POST", "/api/v1/db-remote-hosts", map[string]string{"cidr": "203.0.113.0/24"}, w.sc, nil)
	if rr.Code != 201 || !strings.Contains(fmt.Sprint(rr.json()["warning"]), "localhost") {
		t.Fatalf("remote add: %d %s", rr.Code, rr.Body.String())
	}
	last := ""
	for _, c := range w.agent.calls {
		if strings.HasPrefix(c, "dbuser.apply") {
			last = c
		}
	}
	if !strings.Contains(last, `"hosts":["localhost","203.0.113.0/255.255.255.0"]`) {
		t.Errorf("hosts not re-applied: %s", last)
	}
	if r := w.req(w.admin, "DELETE", "/api/v1/db-remote-hosts?cidr=203.0.113.0/24", nil, w.sc, nil); r.Code != 204 {
		t.Errorf("remote delete: %d", r.Code)
	}
	// password change + delete
	if r := w.req(w.admin, "PATCH", "/api/v1/db-users/"+uid, map[string]string{"password": "another-long-password"}, w.sc, nil); r.Code != 204 {
		t.Errorf("passwd: %d", r.Code)
	}
	if r := w.req(w.admin, "DELETE", "/api/v1/db-users/"+uid, nil, w.sc, nil); r.Code != 204 || w.agent.count("dbuser.drop") != 1 {
		t.Errorf("delete: %d %v", r.Code, w.agent.calls)
	}
	// admin-only: server-wide remote listening
	if r := w.req(w.admin, "POST", "/api/v1/server/mariadb-remote", map[string]bool{"enable": true}, w.sc, nil); r.Code != 403 {
		t.Errorf("user enabling remote access: %d", r.Code)
	}
	if r := w.req(w.admin, "POST", "/api/v1/server/mariadb-remote", map[string]bool{"enable": true}, w.sa, nil); r.Code != 200 || w.st.GetSetting(context.Background(), "db.remote_enabled", "0") != "1" {
		t.Errorf("admin enabling: %d", r.Code)
	}
}

func TestDBExportImportAndSSO(t *testing.T) {
	w := newWebFix(t)
	w.req(w.admin, "POST", "/api/v1/databases", map[string]string{"name": "shop"}, w.sc, nil)
	id := fmt.Sprint(int64(w.req(w.admin, "GET", "/api/v1/databases", nil, w.sc, nil).json()["databases"].([]any)[0].(map[string]any)["id"].(float64)))
	if r := w.req(w.admin, "POST", "/api/v1/databases/"+id+"/export", nil, w.sc, nil); r.Code != 200 || !strings.HasPrefix(fmt.Sprint(r.json()["path"]), "backups/mysql/") {
		t.Errorf("export: %d %s", r.Code, r.Body.String())
	}
	if r := w.req(w.admin, "POST", "/api/v1/databases/"+id+"/import", map[string]string{"path": "backups/mysql/x.sql.gz"}, w.sc, nil); r.Code != 200 {
		t.Errorf("import: %d", r.Code)
	}
	if r := w.req(w.admin, "POST", "/api/v1/databases/"+id+"/repair", nil, w.sc, nil); r.Code != 200 || w.agent.count("db.maintain") != 1 {
		t.Errorf("repair: %d", r.Code)
	}
	r := w.req(w.admin, "POST", "/api/v1/databases/sso", nil, w.sc, map[string]string{"Origin": "http://example.com"})
	if r.Code != 200 {
		t.Fatalf("sso: %d %s", r.Code, r.Body.String())
	}
	url := fmt.Sprint(r.json()["url"])
	if url != "https://example.com:2096/hostrix-signon.php" || strings.Contains(url, "tok_") {
		t.Errorf("sso url must not contain the token: %s", url)
	}
	if !strings.HasPrefix(fmt.Sprint(r.json()["token"]), "tok_") || r.json()["expires_in"].(float64) != 60 {
		t.Errorf("sso: %v", r.json())
	}
	// SSO is interactive only (no API tokens) and needs a database
	tok := w.req(w.admin, "POST", "/api/v1/auth/tokens", map[string]any{"name": "x", "scopes": []string{"write"}}, w.sc, nil).json()["token"].(string)
	if r := w.req(w.admin, "POST", "/api/v1/databases/sso", nil, nil, map[string]string{"Authorization": "Bearer " + tok}); r.Code != 403 {
		t.Errorf("sso via API token: %d", r.Code)
	}
	w.mkUser("bobby", "user", &w.boss.ID, &w.pkg.ID, true)
	sb := w.login(w.admin, "bobby", "passw0rd-bobby")
	if r := w.req(w.admin, "POST", "/api/v1/databases/sso", nil, sb, nil); r.Code != 422 {
		t.Errorf("sso without databases: %d", r.Code)
	}
}

// ---------------------------------------------------------------- DNS

func TestDNSZoneLifecycleViaDomains(t *testing.T) {
	w := newWebFix(t)
	w.enableDNS(t)
	r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	if r.Code != 201 {
		t.Fatalf("create: %d %s", r.Code, r.Body.String())
	}
	if len(w.agent.zones) != 1 {
		t.Fatalf("zones: %+v", w.agent.zones)
	}
	z := w.agent.zones[0]
	got := map[string]bool{}
	for _, rec := range z.Records {
		got[rec.Name+"|"+rec.Type+"|"+rec.Content] = true
	}
	for _, want := range []string{"@|A|203.0.113.7", "www|CNAME|example.com.", "mail|A|203.0.113.7", "@|MX|10 mail.example.com.", "@|TXT|\"v=spf1 a mx ~all\""} {
		if !got[want] {
			t.Errorf("default template record %q missing in %v", want, got)
		}
	}
	for _, rec := range z.Records {
		if rec.Type == "AAAA" {
			t.Error("AAAA published although no IPv6 is configured")
		}
	}
	if z.Kind != "Native" || len(z.Nameservers) != 1 || z.Nameservers[0] != "ns1.panel.test" || z.SOA.Hostmaster != "admin.panel.test" {
		t.Errorf("spec: %+v", z)
	}
	// subdomain -> A record in the parent zone, tagged as system-managed (not editable)
	pid := domID(r)
	if r := w.createDomain(map[string]any{"name": "blog.example.com", "type": "subdomain", "parent_id": pid}, w.sc, ""); r.Code != 201 {
		t.Fatalf("subdomain: %d", r.Code)
	}
	last := w.agent.zones[len(w.agent.zones)-1]
	found := false
	for _, rec := range last.Records {
		found = found || (rec.Name == "blog" && rec.Type == "A")
	}
	if !found {
		t.Errorf("subdomain A missing: %+v", last.Records)
	}
	zones := w.req(w.admin, "GET", "/api/v1/dns/zones", nil, w.sc, nil).json()["zones"].([]any)
	if len(zones) != 1 {
		t.Fatalf("zones: %v", zones)
	}
	zid := fmt.Sprint(int64(zones[0].(map[string]any)["id"].(float64)))
	recs := w.req(w.admin, "GET", "/api/v1/dns/zones/"+zid+"/records", nil, w.sc, nil).json()["records"].([]any)
	var subID string
	for _, x := range recs {
		m := x.(map[string]any)
		if m["managed_by"] == "system" {
			subID = fmt.Sprint(int64(m["id"].(float64)))
		}
	}
	if subID == "" {
		t.Fatal("no system record")
	}
	for _, m := range []string{"DELETE", "PUT"} {
		if r := w.req(w.admin, m, "/api/v1/dns/zones/"+zid+"/records/"+subID, map[string]any{"name": "x", "type": "A", "content": "1.2.3.4"}, w.sc, nil); r.Code != 403 {
			t.Errorf("%s system record: %d", m, r.Code)
		}
	}
	// deleting the subdomain removes its record; deleting the primary removes the zone at the agent
	sub, _ := w.st.GetDomainByName(context.Background(), "blog.example.com")
	w.req(w.admin, "DELETE", "/api/v1/domains/"+idStr(sub.ID), nil, w.sc, nil)
	last = w.agent.zones[len(w.agent.zones)-1]
	for _, rec := range last.Records {
		if rec.Name == "blog" {
			t.Error("subdomain record survived its domain")
		}
	}
	if r := w.req(w.admin, "DELETE", "/api/v1/domains/"+idStr(pid), nil, w.sc, nil); r.Code != 204 {
		t.Fatalf("delete: %d", r.Code)
	}
	if w.agent.count(`dns.zone.remove {"owner":{"username":"alice","uid":10000,"gid":10000},"name":"example.com"}`) != 1 {
		t.Errorf("zone not removed: %v", w.agent.calls)
	}
}

func TestDNSDisabledAndMisconfigured(t *testing.T) {
	w := newWebFix(t)
	r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	if r.Code != 201 || len(w.agent.zones) != 0 {
		t.Errorf("disabled DNS must not create zones: %d %v", r.Code, w.agent.zones)
	}
	_ = w.st.SetSetting(context.Background(), "dns.enabled", "1") // enabled but nothing configured
	r = w.createDomain(map[string]any{"name": "other.com", "type": "addon"}, w.sc, "")
	_, _ = w.st.DB.Exec(`UPDATE packages SET max_domains=5 WHERE id=?`, w.pkg.ID)
	r = w.createDomain(map[string]any{"name": "other.com", "type": "addon"}, w.sc, "")
	if r.Code != 201 || !strings.Contains(r.Body.String(), "DNS is not configured") {
		t.Errorf("misconfigured DNS must warn, not fail: %d %s", r.Code, r.Body.String())
	}
}

func TestDNSRecordEditing(t *testing.T) {
	w := newWebFix(t)
	w.enableDNS(t)
	w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	zid := fmt.Sprint(int64(w.req(w.admin, "GET", "/api/v1/dns/zones", nil, w.sc, nil).json()["zones"].([]any)[0].(map[string]any)["id"].(float64)))
	base := "/api/v1/dns/zones/" + zid + "/records"
	add := func(b map[string]any) resp { return w.req(w.admin, "POST", base, b, w.sc, nil) }

	r := add(map[string]any{"name": "shop", "type": "a", "content": "198.51.100.4", "ttl": 300})
	if r.Code != 201 {
		t.Fatalf("add: %d %s", r.Code, r.Body.String())
	}
	if last := w.agent.zones[len(w.agent.zones)-1]; len(last.Records) < 6 {
		t.Errorf("zone not re-published: %+v", last.Records)
	}
	n := len(w.agent.zones)
	bad := map[string]map[string]any{
		"apex cname":      {"name": "@", "type": "CNAME", "content": "x.example.net"},
		"cname vs a":      {"name": "shop", "type": "CNAME", "content": "x.example.net"},
		"bad ip":          {"name": "x", "type": "A", "content": "999.1.1.1"},
		"bad type":        {"name": "x", "type": "SOA", "content": "x"},
		"label injection": {"name": "a b", "type": "A", "content": "1.2.3.4"},
		"txt newline":     {"name": "x", "type": "TXT", "content": "a\nb"},
		"mx content":      {"name": "@", "type": "MX", "content": "mail.example.com"},
		"ttl too low":     {"name": "x", "type": "A", "content": "1.2.3.4", "ttl": 5},
		"mixed ttl":       {"name": "shop", "type": "A", "content": "198.51.100.5", "ttl": 600},
		"unknown field":   {"name": "x", "type": "A", "content": "1.2.3.4", "evil": 1},
	}
	for name, b := range bad {
		if r := add(b); r.Code != 422 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body.String())
		}
	}
	if len(w.agent.zones) != n {
		t.Error("invalid records reached the agent")
	}
	// agent failure rolls the record back out of the database
	w.agent.failOn = proto.ActDNSZoneApply
	if r := add(map[string]any{"name": "fail", "type": "A", "content": "1.2.3.4"}); r.Code != 502 {
		t.Errorf("failing apply: %d", r.Code)
	}
	w.agent.failOn = ""
	recs, _ := w.st.ListRecords(context.Background(), 1)
	for _, x := range recs {
		if x.Name == "fail" {
			t.Error("record persisted after a failed publish")
		}
	}
	// update and delete
	rid := fmt.Sprint(int64(r.json()["id"].(float64)))
	if r := w.req(w.admin, "PUT", base+"/"+rid, map[string]any{"name": "shop", "type": "A", "content": "198.51.100.9", "ttl": 300}, w.sc, nil); r.Code != 200 {
		t.Errorf("update: %d %s", r.Code, r.Body.String())
	}
	if r := w.req(w.admin, "DELETE", base+"/"+rid, nil, w.sc, nil); r.Code != 204 {
		t.Errorf("delete: %d", r.Code)
	}
	// another customer cannot see or edit the zone
	w.mkUser("bobby", "user", &w.boss.ID, &w.pkg.ID, true)
	sb := w.login(w.admin, "bobby", "passw0rd-bobby")
	for _, tc := range []struct{ m, p string }{{"GET", base}, {"POST", base}, {"POST", "/api/v1/dns/zones/" + zid + "/dnssec"}, {"POST", "/api/v1/dns/zones/" + zid + "/sync"}} {
		if r := w.req(w.admin, tc.m, tc.p, map[string]any{"name": "x", "type": "A", "content": "1.2.3.4", "enabled": true}, sb, nil); r.Code != 404 {
			t.Errorf("bobby %s %s = %d", tc.m, tc.p, r.Code)
		}
	}
}

func TestDNSSECAndTemplateAndCluster(t *testing.T) {
	w := newWebFix(t)
	w.enableDNS(t)
	w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	zid := fmt.Sprint(int64(w.req(w.admin, "GET", "/api/v1/dns/zones", nil, w.sc, nil).json()["zones"].([]any)[0].(map[string]any)["id"].(float64)))
	r := w.req(w.admin, "POST", "/api/v1/dns/zones/"+zid+"/dnssec", map[string]bool{"enabled": true}, w.sc, nil)
	if r.Code != 200 || len(r.json()["ds"].([]any)) != 1 {
		t.Fatalf("dnssec: %d %s", r.Code, r.Body.String())
	}
	if last := w.agent.zones[len(w.agent.zones)-1]; !last.DNSSEC {
		t.Error("DNSSEC flag not sent")
	}
	// template (admin only); invalid placeholders/records rejected
	tpl := map[string]any{"records": []any{map[string]any{"name": "@", "type": "A", "content": "{ip}"}, map[string]any{"name": "www", "type": "CNAME", "content": "{domain}"}}}
	if r := w.req(w.admin, "PUT", "/api/v1/dns/template", tpl, w.sc, nil); r.Code != 403 {
		t.Errorf("user editing the template: %d", r.Code)
	}
	if r := w.req(w.admin, "PUT", "/api/v1/dns/template", tpl, w.sa, nil); r.Code != 200 {
		t.Errorf("template: %d %s", r.Code, r.Body.String())
	}
	if r := w.req(w.admin, "PUT", "/api/v1/dns/template", map[string]any{"records": []any{map[string]any{"name": "@", "type": "A", "content": "{nope}"}}}, w.sa, nil); r.Code != 422 {
		t.Errorf("bad placeholder: %d", r.Code)
	}
	// cluster: adds a secondary, zones become Master with the extra NS, config pushed to the agent
	n := len(w.agent.zones)
	if r := w.req(w.admin, "POST", "/api/v1/dns/cluster", map[string]string{"hostname": "ns2.other.net", "address": "198.51.100.77"}, w.sa, nil); r.Code != 201 {
		t.Fatalf("cluster: %d %s", r.Code, r.Body.String())
	}
	if w.agent.count(`dns.cluster {"secondaries":["198.51.100.77"]}`) != 1 {
		t.Errorf("cluster call: %v", w.agent.calls)
	}
	if len(w.agent.zones) <= n || w.agent.zones[len(w.agent.zones)-1].Kind != "Master" || len(w.agent.zones[len(w.agent.zones)-1].Nameservers) != 2 {
		t.Errorf("zones not re-applied as Master: %+v", w.agent.zones[len(w.agent.zones)-1])
	}
	for _, bad := range []map[string]string{{"hostname": "ns 2", "address": "1.2.3.4"}, {"hostname": "ns2.x.net", "address": "127.0.0.1"}, {"hostname": "ns2.x.net", "address": "nope"}} {
		if r := w.req(w.admin, "POST", "/api/v1/dns/cluster", bad, w.sa, nil); r.Code != 422 {
			t.Errorf("%v: %d", bad, r.Code)
		}
	}
	if r := w.req(w.admin, "POST", "/api/v1/dns/cluster", map[string]string{"hostname": "ns3.x.net", "address": "198.51.100.78"}, w.sc, nil); r.Code != 403 {
		t.Errorf("user adding a cluster node: %d", r.Code)
	}
}

func TestWildcardCertificateUsesDNS01(t *testing.T) {
	w := newWebFix(t)
	w.enableDNS(t)
	id := domID(w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""))
	base := "/api/v1/domains/" + idStr(id) + "/certificate/issue"
	if r := w.req(w.admin, "POST", base, map[string]bool{"wildcard": true}, w.sc, nil); r.Code != 200 {
		t.Fatalf("wildcard: %d %s", r.Code, r.Body.String())
	}
	if got := strings.Join(w.iss.calls[len(w.iss.calls)-1], ","); got != "example.com,*.example.com" {
		t.Errorf("names: %s", got)
	}
	c, _ := w.st.GetCertificate(context.Background(), id)
	if !c.Wildcard || c.Challenge == nil || *c.Challenge != "dns-01" {
		t.Errorf("cert: %+v", c)
	}
	// subdomains cannot request a wildcard; without DNS hosting it is refused
	sub := domID(w.createDomain(map[string]any{"name": "blog.example.com", "type": "subdomain", "parent_id": id}, w.sc, ""))
	if r := w.req(w.admin, "POST", "/api/v1/domains/"+idStr(sub)+"/certificate/issue", map[string]bool{"wildcard": true}, w.sc, nil); r.Code != 422 {
		t.Errorf("wildcard on subdomain: %d", r.Code)
	}
	_ = w.st.SetSetting(context.Background(), "dns.enabled", "0")
	if r := w.req(w.admin, "POST", base, map[string]bool{"wildcard": true}, w.sc, nil); r.Code != 422 {
		t.Errorf("wildcard without DNS: %d", r.Code)
	}
}

// ---------------------------------------------------------------- FTP / SSH

func TestFTPAccounts(t *testing.T) {
	w := newWebFix(t)
	_, _ = w.st.DB.Exec(`UPDATE packages SET max_ftp=2 WHERE id=?`, w.pkg.ID)
	r := w.req(w.admin, "POST", "/api/v1/ftp-accounts", map[string]any{"name": "dev", "password": "a-long-ftp-password", "quota_mb": 100}, w.sc, nil)
	if r.Code != 201 {
		t.Fatalf("create: %d %s", r.Code, r.Body.String())
	}
	if strings.Contains(r.Body.String(), "a-long-ftp-password") || strings.Contains(r.Body.String(), "$2a$") {
		t.Error("response leaks the password or hash")
	}
	var sync string
	for _, c := range w.agent.calls {
		if strings.HasPrefix(c, "ftp.sync") {
			sync = c
		}
	}
	if !strings.Contains(sync, `"username":"alice_dev"`) || !strings.Contains(sync, `"home_subdir":"public_html"`) || !strings.Contains(sync, `"quota_mb":100`) ||
		strings.Contains(sync, "a-long-ftp-password") || !strings.Contains(sync, `"hash":"$2a$`) {
		t.Errorf("sync: %s", sync)
	}
	fid := fmt.Sprint(int64(r.json()["account"].(map[string]any)["id"].(float64)))
	w.req(w.admin, "POST", "/api/v1/ftp-accounts", map[string]any{"name": "two", "password": "a-long-ftp-password"}, w.sc, nil)
	if r := w.req(w.admin, "POST", "/api/v1/ftp-accounts", map[string]any{"name": "three", "password": "a-long-ftp-password"}, w.sc, nil); r.Code != 403 {
		t.Errorf("quota: %d", r.Code)
	}
	n := w.agent.count("ftp.sync")
	for name, b := range map[string]map[string]any{
		"colon":     {"name": "a:b", "password": "a-long-ftp-password"},
		"weak":      {"name": "x1", "password": "short"},
		"traversal": {"name": "x2", "password": "a-long-ftp-password", "home_subdir": "../bobby"},
		"absolute":  {"name": "x3", "password": "a-long-ftp-password", "home_subdir": "/"},
		"foreign":   {"name": "bobby_x", "password": "a-long-ftp-password"},
		"negative":  {"name": "x4", "password": "a-long-ftp-password", "quota_mb": -1},
	} {
		if r := w.req(w.admin, "POST", "/api/v1/ftp-accounts", b, w.sc, nil); r.Code != 422 && r.Code != 403 {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	if w.agent.count("ftp.sync") != n {
		t.Error("invalid input reached the agent")
	}
	// disabling an account removes it from the published set; deletion too
	if r := w.req(w.admin, "PATCH", "/api/v1/ftp-accounts/"+fid, map[string]any{"status": "suspended"}, w.sc, nil); r.Code != 200 {
		t.Fatalf("patch: %d", r.Code)
	}
	lastSync := ""
	for _, c := range w.agent.calls {
		if strings.HasPrefix(c, "ftp.sync") {
			lastSync = c
		}
	}
	if strings.Contains(lastSync, "alice_dev") || !strings.Contains(lastSync, "alice_two") {
		t.Errorf("suspended account still published: %s", lastSync)
	}
	if r := w.req(w.admin, "DELETE", "/api/v1/ftp-accounts/"+fid, nil, w.sc, nil); r.Code != 204 {
		t.Errorf("delete: %d", r.Code)
	}
	// isolation
	w.mkUser("bobby", "user", &w.boss.ID, &w.pkg.ID, true)
	sb := w.login(w.admin, "bobby", "passw0rd-bobby")
	if r := w.req(w.admin, "PATCH", "/api/v1/ftp-accounts/"+fid, map[string]any{"password": "another-long-password"}, sb, nil); r.Code != 404 {
		t.Errorf("cross-tenant patch: %d", r.Code)
	}
	// failed publish leaves no row
	w.agent.failOn = proto.ActFTPSync
	if r := w.req(w.admin, "POST", "/api/v1/ftp-accounts", map[string]any{"name": "gone", "password": "a-long-ftp-password"}, w.sc, nil); r.Code != 502 {
		t.Errorf("agent failure: %d", r.Code)
	}
	w.agent.failOn = ""
	for _, a := range func() []*store.FTPAccount { l, _ := w.st.ListFTP(context.Background(), w.alice.ID); return l }() {
		if a.Username == "alice_gone" {
			t.Error("row survived a failed publish")
		}
	}
}

func TestSSHKeysAndShell(t *testing.T) {
	w := newWebFix(t)
	key := edPubKey(t)
	r := w.req(w.admin, "POST", "/api/v1/ssh-keys", map[string]string{"label": "laptop", "public_key": key}, w.sc, nil)
	if r.Code != 201 {
		t.Fatalf("add: %d %s", r.Code, r.Body.String())
	}
	var sync string
	for _, c := range w.agent.calls {
		if strings.HasPrefix(c, "ssh.sync") {
			sync = c
		}
	}
	if !strings.Contains(sync, `"shell":"none"`) || !strings.Contains(sync, "ssh-ed25519") {
		t.Errorf("sync: %s", sync)
	}
	// duplicates, options and garbage are refused
	if r := w.req(w.admin, "POST", "/api/v1/ssh-keys", map[string]string{"label": "dup", "public_key": key}, w.sc, nil); r.Code != 409 {
		t.Errorf("duplicate: %d", r.Code)
	}
	for _, bad := range []string{`command="/bin/sh" ` + key, "garbage", ""} {
		if r := w.req(w.admin, "POST", "/api/v1/ssh-keys", map[string]string{"label": "x", "public_key": bad}, w.sc, nil); r.Code != 422 {
			t.Errorf("%.30q: %d", bad, r.Code)
		}
	}
	// generate: private key returned once, public half authorized, nothing private stored
	g := w.req(w.admin, "POST", "/api/v1/ssh-keys/generate", map[string]string{"label": "generated"}, w.sc, nil)
	if g.Code != 201 || !strings.Contains(fmt.Sprint(g.json()["private_key"]), "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("generate: %d %s", g.Code, g.Body.String())
	}
	list := w.req(w.admin, "GET", "/api/v1/ssh-keys", nil, w.sc, nil)
	if strings.Contains(list.Body.String(), "PRIVATE KEY") || len(list.json()["keys"].([]any)) != 2 {
		t.Errorf("list: %s", list.Body.String())
	}
	// unauthorizing a key removes it from the published set
	kid := fmt.Sprint(int64(r.json()["id"].(float64)))
	if r := w.req(w.admin, "PATCH", "/api/v1/ssh-keys/"+kid, map[string]bool{"authorized": false}, w.sc, nil); r.Code != 200 {
		t.Fatalf("toggle: %d", r.Code)
	}
	for _, c := range w.agent.calls {
		if strings.HasPrefix(c, "ssh.sync") {
			sync = c
		}
	}
	if strings.Contains(sync, strings.Fields(key)[1]) {
		t.Error("deauthorized key still published")
	}
	// shell: users cannot grant themselves; package must allow; admin can override
	if r := w.req(w.admin, "PATCH", "/api/v1/accounts/"+idStr(w.alice.ID)+"/shell", map[string]string{"mode": "jailed"}, w.sc, nil); r.Code != 404 {
		t.Errorf("self-service shell: %d", r.Code)
	}
	res := w.mkUser("resone", "reseller", &w.boss.ID, nil, false)
	rp, _ := w.st.CreatePackage(context.Background(), store.DefaultPackage(res.ID, "RP"))
	cust := w.mkUser("rescust", "user", &res.ID, &rp.ID, true)
	sr := w.login(w.admin, "resone", "passw0rd-resone")
	if r := w.req(w.admin, "PATCH", "/api/v1/accounts/"+idStr(cust.ID)+"/shell", map[string]string{"mode": "jailed"}, sr, nil); r.Code != 403 {
		t.Errorf("package without shell: %d", r.Code)
	}
	if r := w.req(w.admin, "PATCH", "/api/v1/accounts/"+idStr(w.alice.ID)+"/shell", map[string]string{"mode": "jailed"}, sr, nil); r.Code != 404 {
		t.Errorf("foreign customer: %d", r.Code)
	}
	if r := w.req(w.admin, "PATCH", "/api/v1/accounts/"+idStr(w.alice.ID)+"/shell", map[string]string{"mode": "full"}, w.sa, nil); r.Code != 422 {
		t.Errorf("bad mode: %d", r.Code)
	}
	if r := w.req(w.admin, "PATCH", "/api/v1/accounts/"+idStr(w.alice.ID)+"/shell", map[string]string{"mode": "jailed"}, w.sa, nil); r.Code != 200 {
		t.Fatalf("admin override: %d %s", r.Code, r.Body.String())
	}
	for _, c := range w.agent.calls {
		if strings.HasPrefix(c, "ssh.sync") {
			sync = c
		}
	}
	if !strings.Contains(sync, `"shell":"jailed"`) {
		t.Errorf("shell not applied: %s", sync)
	}
	// failing sync reverts the mode
	w.agent.failOn = proto.ActSSHSync
	if r := w.req(w.admin, "PATCH", "/api/v1/accounts/"+idStr(w.alice.ID)+"/shell", map[string]string{"mode": "none"}, w.sa, nil); r.Code != 502 {
		t.Errorf("agent failure: %d", r.Code)
	}
	w.agent.failOn = ""
	if u, _ := w.st.GetUser(context.Background(), w.alice.ID); u.ShellAccess != "jailed" {
		t.Errorf("mode not reverted: %s", u.ShellAccess)
	}
}

func TestSuspendRevokesFTPAndSSH(t *testing.T) {
	w := newWebFix(t)
	w.req(w.admin, "POST", "/api/v1/ssh-keys", map[string]string{"label": "k", "public_key": edPubKey(t)}, w.sc, nil)
	w.req(w.admin, "POST", "/api/v1/ftp-accounts", map[string]any{"name": "dev", "password": "a-long-ftp-password"}, w.sc, nil)
	if r := w.req(w.admin, "POST", "/api/v1/accounts/"+idStr(w.alice.ID)+"/suspend", map[string]string{"reason": "abuse"}, w.sa, nil); r.Code != 200 {
		t.Fatalf("suspend: %d", r.Code)
	}
	var ftp, sshc string
	for _, c := range w.agent.calls {
		if strings.HasPrefix(c, "ftp.sync") {
			ftp = c
		}
		if strings.HasPrefix(c, "ssh.sync") {
			sshc = c
		}
	}
	if !strings.Contains(ftp, `"accounts":[]`) || !strings.Contains(sshc, `"keys":[]`) {
		t.Errorf("suspension must revoke logins:\n%s\n%s", ftp, sshc)
	}
	w.req(w.admin, "POST", "/api/v1/accounts/"+idStr(w.alice.ID)+"/unsuspend", nil, w.sa, nil)
	for _, c := range w.agent.calls {
		if strings.HasPrefix(c, "ftp.sync") {
			ftp = c
		}
	}
	if !strings.Contains(ftp, "alice_dev") {
		t.Errorf("unsuspend must restore FTP: %s", ftp)
	}
}

func TestAccountDeleteCleansDatabasesAndZones(t *testing.T) {
	w := newWebFix(t)
	w.enableDNS(t)
	w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	w.req(w.admin, "POST", "/api/v1/databases", map[string]string{"name": "shop"}, w.sc, nil)
	w.req(w.admin, "POST", "/api/v1/db-users", map[string]string{"name": "app", "password": "a-long-db-password-1"}, w.sc, nil)
	before := len(w.agent.calls)
	if r := w.req(w.admin, "DELETE", "/api/v1/accounts/"+idStr(w.alice.ID), nil, w.sa, nil); r.Code != 204 {
		t.Fatalf("delete: %d %s", r.Code, r.Body.String())
	}
	var order []string
	for _, c := range w.agent.calls[before:] {
		order = append(order, strings.Fields(c)[0])
	}
	got := strings.Join(order, ",")
	if got != "dbuser.drop,db.drop,dns.zone.remove,account.delete" {
		t.Errorf("cleanup order: %s", got)
	}
	// a cleanup failure aborts the deletion and keeps the row for a retry
	w2 := newWebFix(t)
	w2.req(w2.admin, "POST", "/api/v1/databases", map[string]string{"name": "shop"}, w2.sc, nil)
	w2.agent.failOn = proto.ActDBDrop
	if r := w2.req(w2.admin, "DELETE", "/api/v1/accounts/"+idStr(w2.alice.ID), nil, w2.sa, nil); r.Code != 502 {
		t.Errorf("cleanup failure: %d", r.Code)
	}
	if u, err := w2.st.GetUser(context.Background(), w2.alice.ID); err != nil || u.Status != "pending_delete" {
		t.Errorf("account must stay pending_delete: %+v %v", u, err)
	}
	if w2.agent.count("account.delete") != 0 {
		t.Error("system account deleted although database cleanup failed")
	}
}

func TestPhase4SettingsValidation(t *testing.T) {
	w := newWebFix(t)
	good := map[string]string{"dns.enabled": "1", "dns.ip": "203.0.113.7", "dns.ip6": "2001:db8::7", "dns.ns1": "ns1.example.net", "dns.hostmaster": "admin@example.net"}
	if r := w.req(w.admin, "PUT", "/api/v1/server/settings", map[string]any{"settings": good}, w.sa, nil); r.Code != 200 {
		t.Fatalf("good: %d %s", r.Code, r.Body.String())
	}
	for _, bad := range []map[string]string{{"dns.enabled": "yes"}, {"dns.ip": "2001:db8::1"}, {"dns.ip6": "1.2.3.4"}, {"dns.ns1": "ns 1"}, {"dns.hostmaster": "a.b@example.net"}, {"dns.ip": "1.2.3.4; evil"}} {
		if r := w.req(w.admin, "PUT", "/api/v1/server/settings", map[string]any{"settings": bad}, w.sa, nil); r.Code != 422 {
			t.Errorf("%v accepted: %d", bad, r.Code)
		}
	}
}
