package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/acme"
	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/certs"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
)

type fakeIssuer struct {
	calls  [][]string
	emails []string // ACME contact address of each call
	err    error
}

func (f *fakeIssuer) Issue(_ context.Context, cfg acme.Config, names []string) (*acme.Result, error) {
	f.calls = append(f.calls, names)
	f.emails = append(f.emails, cfg.Email)
	if f.err != nil {
		return nil, f.err
	}
	c, k, err := certs.SelfSigned(names, nil, 90*24*time.Hour)
	if err != nil {
		return nil, err
	}
	return &acme.Result{CertPEM: string(c), KeyPEM: string(k), NotBefore: time.Now(), NotAfter: time.Now().Add(90 * 24 * time.Hour)}, nil
}

// webEnv: admin + a customer "alice" with a package allowing 1 domain, logged in.
type webFix struct {
	*env
	boss  *store.User
	alice *store.User
	pkg   *store.Package
	sa    *sess // admin session
	sc    *sess // alice session
	iss   *fakeIssuer
}

func newWebFix(t *testing.T) *webFix {
	e := newEnv(t)
	iss := &fakeIssuer{}
	e.s.Issuer = iss
	boss := e.mkUser("boss", "admin", nil, nil, false)
	pk := store.DefaultPackage(boss.ID, "P")
	pk.MaxDomains, pk.MaxSubdomains, pk.MaxAliases = 1, 2, 2
	pkg, err := e.st.CreatePackage(context.Background(), pk)
	if err != nil {
		t.Fatal(err)
	}
	alice := e.mkUser("alice", "user", &boss.ID, &pkg.ID, true)
	e.s.loginIP, e.s.loginUser = auth.NewLimiter(10000, time.Minute), auth.NewLimiter(10000, time.Minute) // many logins per test
	return &webFix{env: e, boss: boss, alice: alice, pkg: pkg, iss: iss,
		sa: e.login(e.admin, "boss", "passw0rd-boss"), sc: e.login(e.admin, "alice", "passw0rd-alice")}
}

func (w *webFix) createDomain(body map[string]any, s *sess, q string) resp {
	return w.req(w.admin, "POST", "/api/v1/domains"+q, body, s, nil)
}

func domID(r resp) int64 { return int64(r.json()["domain"].(map[string]any)["id"].(float64)) }

func TestDomainCreateFlow(t *testing.T) {
	w := newWebFix(t)
	r := w.createDomain(map[string]any{"name": "Example.COM", "type": "primary"}, w.sc, "")
	if r.Code != 201 {
		t.Fatalf("create: %d %s", r.Code, r.Body.String())
	}
	d := r.json()["domain"].(map[string]any)
	if d["name"] != "example.com" || d["docroot"] != "domains/example.com/public_html" || d["php_version"] != "8.3" || d["status"] != "active" {
		t.Errorf("domain: %v", d)
	}
	if d["certificate"] == nil || d["certificate"].(map[string]any)["type"] != "selfsigned" {
		t.Errorf("expected a self-signed certificate: %v", d["certificate"])
	}
	// first apply: no SSL; after the certificate: SSL on
	if len(w.agent.specs) != 2 || w.agent.specs[0].SSL || !w.agent.specs[1].SSL {
		t.Fatalf("apply sequence wrong: %+v", w.agent.specs)
	}
	s := w.agent.specs[1]
	if s.Owner.Username != "alice" || s.Owner.UID != 10000 || !s.IncludeWWW || s.PHPVersion != "8.3" || s.PoolMaxChildren != 8 || s.Suspended {
		t.Errorf("spec: %+v", s)
	}
	if w.agent.count("cert.install") != 1 {
		t.Error("certificate not installed via agent")
	}
	// a private key never appears in API responses
	if strings.Contains(r.Body.String(), "PRIVATE KEY") {
		t.Error("response leaks private key")
	}
	// key is encrypted at rest
	var enc []byte
	_ = w.st.DB.QueryRow(`SELECT key_enc FROM certificates`).Scan(&enc)
	if len(enc) == 0 || strings.Contains(string(enc), "PRIVATE KEY") {
		t.Error("certificate key must be encrypted in the database")
	}
}

func TestDomainQuotasAndTypes(t *testing.T) {
	w := newWebFix(t)
	if r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""); r.Code != 201 {
		t.Fatalf("primary: %d %s", r.Code, r.Body.String())
	}
	if r := w.createDomain(map[string]any{"name": "other.com", "type": "addon"}, w.sc, ""); r.Code != 403 {
		t.Errorf("max_domains=1 must block the addon: %d %s", r.Code, r.Body.String())
	}
	parent := int64(1)
	for name, tc := range map[string]struct {
		body map[string]any
		want int
	}{
		"subdomain ok":             {map[string]any{"name": "blog.example.com", "type": "subdomain", "parent_id": parent}, 201},
		"subdomain wrong suffix":   {map[string]any{"name": "blog.other.com", "type": "subdomain", "parent_id": parent}, 422},
		"subdomain missing parent": {map[string]any{"name": "x.example.com", "type": "subdomain"}, 422},
		"subdomain unknown parent": {map[string]any{"name": "x.example.com", "type": "subdomain", "parent_id": 999}, 422},
		"alias ok":                 {map[string]any{"name": "example.org", "type": "alias", "parent_id": parent}, 201},
		"bad type":                 {map[string]any{"name": "a.com", "type": "weird"}, 422},
		"bad name":                 {map[string]any{"name": "a.com;rm", "type": "alias", "parent_id": parent}, 422},
		"unknown field":            {map[string]any{"name": "a.com", "type": "alias", "parent_id": parent, "evil": 1}, 422},
		"docroot traversal":        {map[string]any{"name": "t.example.com", "type": "subdomain", "parent_id": parent, "docroot": "../../etc"}, 422},
		"php not installed":        {map[string]any{"name": "p.example.com", "type": "subdomain", "parent_id": parent, "php_version": "5.6"}, 422},
	} {
		if r := w.createDomain(tc.body, w.sc, ""); r.Code != tc.want {
			t.Errorf("%s: got %d want %d (%s)", name, r.Code, tc.want, r.Body.String())
		}
	}
	// map order is random, so the duplicate check runs after the loop
	if r := w.createDomain(map[string]any{"name": "example.org", "type": "alias", "parent_id": parent}, w.sc, ""); r.Code != 409 {
		t.Errorf("duplicate alias name: %d", r.Code)
	}
	if a, _ := w.st.GetDomainByName(context.Background(), "example.org"); a == nil || a.Status != "active" {
		t.Errorf("alias status: %+v", a)
	}
	// subdomain defaults
	sub, _ := w.st.GetDomainByName(context.Background(), "blog.example.com")
	if sub == nil || sub.DocRoot != "domains/blog.example.com/public_html" {
		t.Errorf("subdomain docroot: %+v", sub)
	}
	// the alias is served by the parent's vhost
	if s := w.agent.lastSpec(); s.Name == "" {
		t.Fatal("no spec")
	}
	var found bool
	for _, s := range w.agent.specs {
		if s.Name == "example.com" && len(s.Aliases) == 1 && s.Aliases[0] == "example.org" {
			found = true
		}
	}
	if !found {
		t.Error("parent vhost was not re-applied with the alias")
	}
	// removing the alias re-applies the parent without it
	al, _ := w.st.GetDomainByName(context.Background(), "example.org")
	if r := w.req(w.admin, "DELETE", "/api/v1/domains/"+idStr(al.ID), nil, w.sc, nil); r.Code != 204 {
		t.Fatalf("delete alias: %d %s", r.Code, r.Body.String())
	}
	if s := w.agent.lastSpec(); s.Name != "example.com" || len(s.Aliases) != 0 {
		t.Errorf("after alias delete: %+v", s)
	}
	// alias quota (2): fill, then exceed
	w.createDomain(map[string]any{"name": "a1.com", "type": "alias", "parent_id": parent}, w.sc, "")
	w.createDomain(map[string]any{"name": "a2.com", "type": "alias", "parent_id": parent}, w.sc, "")
	if r := w.createDomain(map[string]any{"name": "a3.com", "type": "alias", "parent_id": parent}, w.sc, ""); r.Code != 403 {
		t.Errorf("alias quota: %d", r.Code)
	}
}

func TestDomainTenantIsolation(t *testing.T) {
	w := newWebFix(t)
	bob := w.mkUser("bobby", "user", &w.boss.ID, &w.pkg.ID, true)
	sb := w.login(w.admin, "bobby", "passw0rd-bobby")
	r := w.createDomain(map[string]any{"name": "alice.com", "type": "primary"}, w.sc, "")
	id := idStr(domID(r))
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/v1/domains/" + id}, {"PATCH", "/api/v1/domains/" + id}, {"DELETE", "/api/v1/domains/" + id},
		{"POST", "/api/v1/domains/" + id + "/sync"}, {"GET", "/api/v1/domains/" + id + "/redirects"},
		{"POST", "/api/v1/domains/" + id + "/certificate/issue"}, {"DELETE", "/api/v1/domains/" + id + "/certificate"},
		{"GET", "/api/v1/domains/" + id + "/protected-dirs"}, {"PUT", "/api/v1/domains/" + id + "/php"},
	} {
		if r := w.req(w.admin, tc.method, tc.path, map[string]any{}, sb, nil); r.Code != 404 {
			t.Errorf("bobby %s %s = %d want 404", tc.method, tc.path, r.Code)
		}
	}
	// bobby cannot reach alice's account via account_id
	if r := w.req(w.admin, "GET", "/api/v1/domains?account_id="+idStr(w.alice.ID), nil, sb, nil); r.Code != 404 {
		t.Errorf("account_id by another user: %d", r.Code)
	}
	if l := w.req(w.admin, "GET", "/api/v1/domains", nil, sb, nil).json()["domains"].([]any); len(l) != 0 {
		t.Errorf("bobby sees %d domains", len(l))
	}
	// admin can act for alice
	if r := w.req(w.admin, "GET", "/api/v1/domains?account_id="+idStr(w.alice.ID), nil, w.sa, nil); r.Code != 200 {
		t.Errorf("admin list: %d", r.Code)
	}
	// reseller sees only own customers
	res := w.mkUser("resone", "reseller", &w.boss.ID, nil, false)
	rp, _ := w.st.CreatePackage(context.Background(), store.DefaultPackage(res.ID, "RP"))
	rc := w.mkUser("rescust", "user", &res.ID, &rp.ID, true)
	sr := w.login(w.admin, "resone", "passw0rd-resone")
	if r := w.req(w.admin, "GET", "/api/v1/domains?account_id="+idStr(w.alice.ID), nil, sr, nil); r.Code != 404 {
		t.Errorf("reseller reading foreign customer: %d", r.Code)
	}
	if r := w.createDomain(map[string]any{"name": "cust.com", "type": "primary"}, sr, "?account_id="+idStr(rc.ID)); r.Code != 201 {
		t.Errorf("reseller creating for own customer: %d %s", r.Code, r.Body.String())
	}
	if r := w.createDomain(map[string]any{"name": "x.com", "type": "primary"}, sr, ""); r.Code != 422 {
		t.Errorf("reseller without hosting: %d", r.Code)
	}
	_ = bob
}

func TestDomainValidationNeverReachesAgent(t *testing.T) {
	w := newWebFix(t)
	r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	base := "/api/v1/domains/" + idStr(domID(r))
	before := w.agent.count("domain.apply")
	for name, tc := range map[string]struct {
		method, path string
		body         any
	}{
		"redirect injection":   {"POST", base + "/redirects", map[string]any{"path": "/", "target": "https://x.com/$host"}},
		"redirect bad scheme":  {"POST", base + "/redirects", map[string]any{"path": "/", "target": "ftp://x.com"}},
		"redirect bad code":    {"POST", base + "/redirects", map[string]any{"path": "/a", "target": "https://x.com", "code": 200}},
		"php unknown key":      {"PUT", base + "/php", map[string]any{"settings": map[string]string{"auto_prepend_file": "/x"}}},
		"php bad value":        {"PUT", base + "/php", map[string]any{"settings": map[string]string{"memory_limit": "1G; evil"}}},
		"error page code":      {"PUT", base + "/error-pages", map[string]any{"code": 200, "path": "a.html"}},
		"error page traversal": {"PUT", base + "/error-pages", map[string]any{"code": 404, "path": "../../etc/passwd"}},
		"protected traversal":  {"POST", base + "/protected-dirs", map[string]any{"path": "../x"}},
		"protected realm":      {"POST", base + "/protected-dirs", map[string]any{"path": "a", "realm": "x\"; evil"}},
		"patch docroot":        {"PATCH", base, map[string]any{"docroot": "/etc"}},
		"patch www mode":       {"PATCH", base, map[string]any{"www_mode": "bad"}},
		"patch php version":    {"PATCH", base, map[string]any{"php_version": "4.0"}},
		"patch hotlink host":   {"PATCH", base, map[string]any{"hotlink_allowed": []string{"x y"}}},
		"patch hotlink ext":    {"PATCH", base, map[string]any{"hotlink_enabled": true, "hotlink_extensions": []string{"php"}}},
	} {
		if r := w.req(w.admin, tc.method, tc.path, tc.body, w.sc, nil); r.Code != 422 {
			t.Errorf("%s: %d (%s)", name, r.Code, r.Body.String())
		}
	}
	if w.agent.count("domain.apply") != before {
		t.Error("invalid input reached the agent")
	}
	// the domain row was not altered by rejected patches
	d, _ := w.st.GetDomain(context.Background(), domID(r))
	if d.DocRoot != "domains/example.com/public_html" || d.WWWMode != "none" {
		t.Errorf("rejected patch changed state: %+v", d)
	}
}

func TestDomainPatchAndRevert(t *testing.T) {
	w := newWebFix(t)
	r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	id := domID(r)
	base := "/api/v1/domains/" + idStr(id)
	if r := w.req(w.admin, "PATCH", base, map[string]any{"force_https": true, "www_mode": "add_www"}, w.sc, nil); r.Code != 200 {
		t.Fatalf("patch: %d %s", r.Code, r.Body.String())
	}
	if s := w.agent.lastSpec(); !s.ForceHTTPS || s.WWWMode != "add_www" {
		t.Errorf("spec: %+v", s)
	}
	// PHP version change drops the now-unused 8.3 pool
	if r := w.req(w.admin, "PATCH", base, map[string]any{"php_version": "8.2"}, w.sc, nil); r.Code != 200 {
		t.Fatalf("php switch: %d", r.Code)
	}
	if s := w.agent.lastSpec(); s.PHPVersion != "8.2" || len(s.DropPools) != 1 || s.DropPools[0] != "8.3" {
		t.Errorf("pool drop: %+v", s)
	}
	// agent failure reverts the DB to the last good state
	w.agent.failOn = proto.ActDomainApply
	if r := w.req(w.admin, "PATCH", base, map[string]any{"docroot": "elsewhere", "force_https": false}, w.sc, nil); r.Code != 502 {
		t.Fatalf("expected 502, got %d", r.Code)
	}
	w.agent.failOn = ""
	d, _ := w.st.GetDomain(context.Background(), id)
	if d.DocRoot != "domains/example.com/public_html" || !d.ForceHTTPS {
		t.Errorf("patch not reverted: %+v", d)
	}
}

func TestForceHTTPSNeedsCertificate(t *testing.T) {
	w := newWebFix(t)
	w.agent.failOn = proto.ActCertInstall // self-signed installation fails: domain stays HTTP-only
	r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	if r.Code != 201 || len(r.json()["warnings"].([]any)) == 0 {
		t.Fatalf("create should succeed with a warning: %d %s", r.Code, r.Body.String())
	}
	w.agent.failOn = ""
	if r := w.req(w.admin, "PATCH", "/api/v1/domains/"+idStr(domID(r)), map[string]any{"force_https": true}, w.sc, nil); r.Code != 422 {
		t.Errorf("force_https without a certificate: %d", r.Code)
	}
}

func TestDomainCreateAgentFailureCompensates(t *testing.T) {
	w := newWebFix(t)
	w.agent.failOn = proto.ActDomainApply
	if r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""); r.Code != 502 {
		t.Fatalf("want 502, got %d", r.Code)
	}
	if _, err := w.st.GetDomainByName(context.Background(), "example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Error("domain row must not survive a failed apply")
	}
	w.agent.failOn = ""
	if r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""); r.Code != 201 {
		t.Errorf("retry: %d", r.Code)
	}
}

func TestRedirectsErrorPagesPHPProtected(t *testing.T) {
	w := newWebFix(t)
	id := domID(w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""))
	base := "/api/v1/domains/" + idStr(id)

	if r := w.req(w.admin, "POST", base+"/redirects", map[string]any{"path": "/old", "target": "https://example.net/new", "code": 302}, w.sc, nil); r.Code != 201 {
		t.Fatalf("redirect: %d %s", r.Code, r.Body.String())
	}
	if r := w.req(w.admin, "POST", base+"/redirects", map[string]any{"path": "/old", "target": "https://x.net"}, w.sc, nil); r.Code != 409 {
		t.Errorf("duplicate redirect: %d", r.Code)
	}
	if s := w.agent.lastSpec(); len(s.Redirects) != 1 || s.Redirects[0].Code != 302 {
		t.Errorf("spec redirects: %+v", s.Redirects)
	}
	rid := w.req(w.admin, "GET", base+"/redirects", nil, w.sc, nil).json()["redirects"].([]any)[0].(map[string]any)["id"]
	if r := w.req(w.admin, "DELETE", base+"/redirects/"+fmt.Sprint(int64(rid.(float64))), nil, w.sc, nil); r.Code != 204 {
		t.Errorf("delete redirect: %d", r.Code)
	}
	if s := w.agent.lastSpec(); len(s.Redirects) != 0 {
		t.Error("redirect still in spec")
	}
	// a failing apply rolls the new redirect back out of the DB
	w.agent.failOn = proto.ActDomainApply
	if r := w.req(w.admin, "POST", base+"/redirects", map[string]any{"path": "/x", "target": "https://x.net"}, w.sc, nil); r.Code != 502 {
		t.Errorf("failing apply: %d", r.Code)
	}
	w.agent.failOn = ""
	if rs, _ := w.st.ListRedirects(context.Background(), id); len(rs) != 0 {
		t.Errorf("redirect persisted after failed apply: %+v", rs)
	}

	// PHP settings
	if r := w.req(w.admin, "PUT", base+"/php", map[string]any{"settings": map[string]string{"memory_limit": "512M", "upload_max_filesize": "64M"}}, w.sc, nil); r.Code != 200 {
		t.Fatalf("php: %d %s", r.Code, r.Body.String())
	}
	if s := w.agent.lastSpec(); s.PHPSettings["memory_limit"] != "512M" {
		t.Errorf("php settings: %+v", s.PHPSettings)
	}
	// error pages
	if r := w.req(w.admin, "PUT", base+"/error-pages", map[string]any{"code": 404, "path": "errors/404.html"}, w.sc, nil); r.Code != 200 {
		t.Fatalf("error page: %d %s", r.Code, r.Body.String())
	}
	if s := w.agent.lastSpec(); len(s.ErrorPages) != 1 || s.ErrorPages[0].Path != "errors/404.html" {
		t.Errorf("error pages: %+v", s.ErrorPages)
	}
	// protected directory + user: bcrypt hash reaches the agent, never the client
	pd := w.req(w.admin, "POST", base+"/protected-dirs", map[string]any{"path": "/admin/", "realm": "Staff"}, w.sc, nil)
	if pd.Code != 201 {
		t.Fatalf("protected dir: %d %s", pd.Code, pd.Body.String())
	}
	pid := fmt.Sprint(int64(pd.json()["id"].(float64)))
	if r := w.req(w.admin, "POST", base+"/protected-dirs/"+pid+"/users", map[string]any{"username": "bob", "password": "short"}, w.sc, nil); r.Code != 422 {
		t.Errorf("weak password: %d", r.Code)
	}
	if r := w.req(w.admin, "POST", base+"/protected-dirs/"+pid+"/users", map[string]any{"username": "bob", "password": "correct-horse"}, w.sc, nil); r.Code != 204 {
		t.Fatalf("add user: %d %s", r.Code, r.Body.String())
	}
	s := w.agent.lastSpec()
	if len(s.ProtectedDirs) != 1 || s.ProtectedDirs[0].Path != "admin" || len(s.ProtectedDirs[0].Users) != 1 || !strings.HasPrefix(s.ProtectedDirs[0].Users[0].Hash, "$2a$") {
		t.Errorf("protected dirs: %+v", s.ProtectedDirs)
	}
	listing := w.req(w.admin, "GET", base+"/protected-dirs", nil, w.sc, nil).Body.String()
	if strings.Contains(listing, "$2a$") || strings.Contains(listing, "correct-horse") || !strings.Contains(listing, `"bob"`) {
		t.Errorf("listing leaks hashes or hides users: %s", listing)
	}
	// a user of one domain's protected dir cannot be deleted through another domain
	if r := w.req(w.admin, "DELETE", base+"/protected-dirs/"+pid, nil, w.sc, nil); r.Code != 204 {
		t.Errorf("delete protected dir: %d", r.Code)
	}
}

func TestCertificateFlows(t *testing.T) {
	w := newWebFix(t)
	id := domID(w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""))
	w.createDomain(map[string]any{"name": "example.org", "type": "alias", "parent_id": id}, w.sc, "")
	base := "/api/v1/domains/" + idStr(id)

	// Let's Encrypt covers www and aliases
	if r := w.req(w.admin, "POST", base+"/certificate/issue", nil, w.sc, nil); r.Code != 200 {
		t.Fatalf("issue: %d %s", r.Code, r.Body.String())
	}
	if got := strings.Join(w.iss.calls[0], ","); got != "example.com,www.example.com,example.org,www.example.org" {
		t.Errorf("names: %s", got)
	}
	c, _ := w.st.GetCertificate(context.Background(), id)
	if c.Type != "letsencrypt" || !c.AutoRenew {
		t.Errorf("cert row: %+v", c)
	}
	// issuer failure keeps the existing certificate and reports the reason
	w.iss.err = errors.New("validation of example.com failed")
	r := w.req(w.admin, "POST", base+"/certificate/issue", nil, w.sc, nil)
	if r.Code != 502 || !strings.Contains(r.Body.String(), "validation of example.com failed") {
		t.Errorf("failure: %d %s", r.Code, r.Body.String())
	}
	if c2, _ := w.st.GetCertificate(context.Background(), id); c2.Type != "letsencrypt" {
		t.Error("existing certificate was replaced by a failed issuance")
	}
	w.iss.err = nil

	// custom upload: valid, mismatched key, garbage
	crt, key, _ := certs.SelfSigned([]string{"example.com"}, nil, 24*time.Hour)
	_, otherKey, _ := certs.SelfSigned([]string{"other.com"}, nil, 24*time.Hour)
	if r := w.req(w.admin, "POST", base+"/certificate/upload", map[string]string{"cert_pem": string(crt), "key_pem": string(otherKey)}, w.sc, nil); r.Code != 422 {
		t.Errorf("mismatched key: %d", r.Code)
	}
	if r := w.req(w.admin, "POST", base+"/certificate/upload", map[string]string{"cert_pem": "x", "key_pem": "y"}, w.sc, nil); r.Code != 422 {
		t.Errorf("garbage: %d", r.Code)
	}
	if r := w.req(w.admin, "POST", base+"/certificate/upload", map[string]string{"cert_pem": string(crt), "key_pem": string(key)}, w.sc, nil); r.Code != 200 {
		t.Fatalf("upload: %d %s", r.Code, r.Body.String())
	}
	if c3, _ := w.st.GetCertificate(context.Background(), id); c3.Type != "custom" || c3.AutoRenew {
		t.Errorf("custom cert: %+v", c3)
	}

	// removing HTTPS re-applies the vhost WITHOUT ssl before the files are deleted
	w.req(w.admin, "PATCH", base, map[string]any{"force_https": true}, w.sc, nil)
	before := len(w.agent.calls)
	if r := w.req(w.admin, "DELETE", base+"/certificate", nil, w.sc, nil); r.Code != 204 {
		t.Fatalf("delete cert: %d", r.Code)
	}
	tail := w.agent.calls[before:]
	if len(tail) < 2 || !strings.HasPrefix(tail[0], "domain.apply") || !strings.HasPrefix(tail[len(tail)-1], "cert.remove") {
		t.Fatalf("order wrong: %v", tail)
	}
	if s := w.agent.lastSpec(); s.SSL || s.ForceHTTPS {
		t.Errorf("vhost still references SSL: %+v", s)
	}
	if d, _ := w.st.GetDomain(context.Background(), id); d.ForceHTTPS {
		t.Error("force_https must be cleared")
	}
	// pending domains cannot request certificates
	_ = w.st.SetDomainStatus(context.Background(), id, "error", nil)
	if r := w.req(w.admin, "POST", base+"/certificate/issue", nil, w.sc, nil); r.Code != 409 {
		t.Errorf("issue on non-active domain: %d", r.Code)
	}
}

func TestCertificateRenewal(t *testing.T) {
	w := newWebFix(t)
	ctx := context.Background()
	mk := func(name string, daysLeft int) (*store.Domain, *store.Certificate) {
		d, _ := w.st.CreateDomain(ctx, store.Domain{UserID: w.alice.ID, Name: name, Type: "addon", DocRoot: "d/" + name, WWWMode: "none"})
		crt, key, _ := certs.SelfSigned([]string{name}, nil, 24*time.Hour)
		enc, _ := w.s.Key.Seal(key, certAAD(d.ID))
		_ = w.st.ReplaceCertificate(ctx, store.Certificate{DomainID: d.ID, Type: "letsencrypt", SANs: fmt.Sprintf(`["%s","www.%s"]`, name, name),
			CertPEM: string(crt), KeyEnc: enc, NotBefore: store.Format(time.Now()), NotAfter: store.Format(time.Now().Add(time.Duration(daysLeft) * 24 * time.Hour)), AutoRenew: true})
		c, _ := w.st.GetCertificate(ctx, d.ID)
		return d, c
	}
	due, _ := mk("due.com", 10)
	mk("fresh.com", 60)
	susp, _ := mk("susp.com", 5)
	_ = w.st.SetUserStatus(ctx, w.alice.ID, "active", nil)

	other := w.mkUser("carol", "user", &w.boss.ID, &w.pkg.ID, true)
	_ = w.st.SetUserStatus(ctx, other.ID, "suspended", nil)
	_, _ = w.st.DB.Exec(`UPDATE domains SET user_id=? WHERE id=?`, other.ID, susp.ID)

	w.s.RenewDue(ctx)
	if len(w.iss.calls) != 1 || strings.Join(w.iss.calls[0], ",") != "due.com,www.due.com" {
		t.Fatalf("renewal calls: %v", w.iss.calls)
	}
	c, _ := w.st.GetCertificate(ctx, due.ID)
	if !store.ParseTime(c.NotAfter).After(time.Now().Add(20 * 24 * time.Hour)) {
		t.Errorf("certificate not replaced: %+v", c)
	}
	// a failing renewal records the error and keeps the old certificate
	w.iss.err = errors.New("rate limited")
	_, _ = w.st.DB.Exec(`UPDATE certificates SET not_after=? WHERE domain_id=?`, store.Format(time.Now().Add(24*time.Hour)), due.ID)
	w.s.RenewDue(ctx)
	c, _ = w.st.GetCertificate(ctx, due.ID)
	if c.LastError == nil || !strings.Contains(*c.LastError, "rate limited") {
		t.Errorf("error not recorded: %+v", c)
	}
}

func TestSuspendTurnsWebsitesIntoMaintenance(t *testing.T) {
	w := newWebFix(t)
	w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	base := "/api/v1/accounts/" + idStr(w.alice.ID)
	if r := w.req(w.admin, "POST", base+"/suspend", map[string]string{"reason": "abuse"}, w.sa, nil); r.Code != 200 {
		t.Fatalf("suspend: %d %s", r.Code, r.Body.String())
	}
	if s := w.agent.lastSpec(); s.Name != "example.com" || !s.Suspended {
		t.Errorf("vhost not suspended: %+v", s)
	}
	if r := w.req(w.admin, "POST", base+"/unsuspend", nil, w.sa, nil); r.Code != 200 {
		t.Fatalf("unsuspend: %d", r.Code)
	}
	if s := w.agent.lastSpec(); s.Suspended {
		t.Errorf("vhost still suspended: %+v", s)
	}
}

func TestDomainDeleteRemovesVhostsAndPools(t *testing.T) {
	w := newWebFix(t)
	id := domID(w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""))
	w.createDomain(map[string]any{"name": "blog.example.com", "type": "subdomain", "parent_id": id}, w.sc, "")
	before := len(w.agent.calls)
	if r := w.req(w.admin, "DELETE", "/api/v1/domains/"+idStr(id), nil, w.sc, nil); r.Code != 204 {
		t.Fatalf("delete: %d %s", r.Code, r.Body.String())
	}
	var removes []string
	for _, c := range w.agent.calls[before:] {
		if strings.HasPrefix(c, "domain.remove") {
			removes = append(removes, c)
		}
	}
	if len(removes) != 2 || !strings.Contains(removes[1], `"remove_pools_for":["8.3"]`) || !strings.Contains(removes[0], `"remove_cert":true`) {
		t.Errorf("removals: %v", removes)
	}
	if ds, _ := w.st.ListDomains(context.Background(), w.alice.ID); len(ds) != 0 {
		t.Errorf("domains left: %d", len(ds))
	}
	// agent failure keeps the row so the delete can be retried
	id2 := domID(w.createDomain(map[string]any{"name": "again.com", "type": "primary"}, w.sc, ""))
	w.agent.failOn = proto.ActDomainRemove
	if r := w.req(w.admin, "DELETE", "/api/v1/domains/"+idStr(id2), nil, w.sc, nil); r.Code != 502 {
		t.Errorf("agent failure: %d", r.Code)
	}
	if _, err := w.st.GetDomain(context.Background(), id2); err != nil {
		t.Error("row must remain after a failed removal")
	}
}

func TestCertificateContactEmail(t *testing.T) {
	w := newWebFix(t)
	ctx := context.Background()
	if err := w.st.SetSetting(ctx, "acme.email", "ops@example.net"); err != nil {
		t.Fatal(err)
	}
	id := domID(w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""))
	issue := func(want string) {
		t.Helper()
		r := w.req(w.admin, "POST", "/api/v1/domains/"+idStr(id)+"/certificate/issue", nil, w.sc, nil)
		if r.Code != 200 {
			t.Fatalf("issue: %d %s", r.Code, r.Body.String())
		}
		if got := w.iss.emails[len(w.iss.emails)-1]; got != want {
			t.Errorf("ACME contact = %q, want %q", got, want)
		}
	}
	// the domain owner's account address wins over the server-wide one
	issue("alice@example.com")
	// an unusable owner address (dotless host) falls back to the server setting
	if _, err := w.st.DB.Exec(`UPDATE users SET email='alice@myserver' WHERE id=?`, w.alice.ID); err != nil {
		t.Fatal(err)
	}
	issue("ops@example.net")
}

func TestServerSettings(t *testing.T) {
	w := newWebFix(t)
	if r := w.req(w.admin, "PUT", "/api/v1/server/settings", map[string]any{"settings": map[string]string{"acme.email": "a@b.co"}}, w.sc, nil); r.Code != 403 {
		t.Errorf("user changing settings: %d", r.Code)
	}
	for _, bad := range []map[string]string{{"acme.directory_url": "http://insecure"}, {"acme.email": "nope"}, {"acme.ca_file": "../x"}, {"evil.key": "1"}} {
		if r := w.req(w.admin, "PUT", "/api/v1/server/settings", map[string]any{"settings": bad}, w.sa, nil); r.Code != 422 {
			t.Errorf("%v accepted: %d", bad, r.Code)
		}
	}
	good := map[string]string{"acme.email": "ops@example.com", "acme.directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory"}
	r := w.req(w.admin, "PUT", "/api/v1/server/settings", map[string]any{"settings": good}, w.sa, nil)
	if r.Code != 200 || w.s.acmeConfig(context.Background()).Email != "ops@example.com" {
		t.Errorf("settings: %d %s", r.Code, r.Body.String())
	}
}

func TestPHPVersionsEndpoint(t *testing.T) {
	w := newWebFix(t)
	r := w.req(w.admin, "GET", "/api/v1/php/versions", nil, w.sc, nil)
	if r.Code != 200 || r.json()["default"] != "8.3" {
		t.Errorf("%d %s", r.Code, r.Body.String())
	}
	var m map[string]any
	_ = json.Unmarshal(r.Body.Bytes(), &m)
	if len(m["editable_settings"].([]any)) < 10 {
		t.Error("editable settings missing")
	}
}

func TestDomainCreateAsksForPreviewPage(t *testing.T) {
	w := newWebFix(t)
	r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	if r.Code != 201 {
		t.Fatalf("create: %d %s", r.Code, r.Body.String())
	}
	if !w.agent.specs[0].PreviewPage {
		t.Error("new domain did not ask for a preview page")
	}
	n := len(w.agent.specs)
	id := domID(r)
	if r := w.req(w.admin, "PATCH", "/api/v1/domains/"+idStr(id), map[string]any{"docroot": "elsewhere"}, w.sc, nil); r.Code != 200 {
		t.Fatalf("patch: %d", r.Code)
	}
	if r := w.createDomain(map[string]any{"name": "alias.com", "type": "alias", "parent_id": id}, w.sc, ""); r.Code != 201 {
		t.Fatalf("alias: %d %s", r.Code, r.Body.String())
	}
	for _, s := range w.agent.specs[n:] {
		if s.PreviewPage {
			t.Errorf("unexpected preview page request: %+v", s)
		}
	}
}

func TestDomainCreateReportsPreviewWarning(t *testing.T) {
	w := newWebFix(t)
	w.agent.applyWarnings = []string{"preview page could not be written"}
	r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, "")
	if r.Code != 201 || !strings.Contains(r.Body.String(), "preview page could not be written") {
		t.Errorf("create: %d %s", r.Code, r.Body.String())
	}
}
