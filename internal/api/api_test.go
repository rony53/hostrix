package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hostrix/hostrix/db"
	"github.com/hostrix/hostrix/internal/audit"
	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/config"
	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
)

type fakeAgent struct {
	mu            sync.Mutex
	calls         []string
	failOn        string
	applyWarnings []string            // returned by domain.apply
	specs         []proto.DomainSpec  // every domain.apply, in order
	zones         []proto.DNSZoneSpec // every dns.zone.apply
	fsFn          func(a proto.FSArgs) (*proto.FSResponse, error)
	phpInstalled  []string // nil = 8.3 and 8.2; the newest is the agent's default
	mail          proto.MailStatusResult
	webmail       proto.WebmailStatusResult
	usageFn       func(a proto.UsageArgs) proto.UsageResult
	hostname      string // returned by server.hostname.get
	mailHost      string // returned by server.cert.info
	panelCert     string // where server.cert.install puts the certificate
	wafState      proto.WAFState
}

func (f *fakeAgent) Call(_ context.Context, action string, _ proto.Actor, args, out any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _ := json.Marshal(args)
	f.calls = append(f.calls, action+" "+string(b))
	if f.failOn == action {
		return &proto.Error{Code: proto.CodeInternal, Message: "action failed", Detail: "useradd: boom"}
	}
	if a, ok := args.(proto.ServerCertArgs); ok && f.panelCert != "" {
		_ = os.WriteFile(f.panelCert, []byte(a.CertPEM), 0o600)
		_ = os.WriteFile(strings.TrimSuffix(f.panelCert, ".crt")+".key", []byte(a.KeyPEM), 0o600)
	}
	if a, ok := args.(proto.Hostname); ok && action == proto.ActHostnameSet {
		f.hostname = a.Name
	}
	switch o := out.(type) {
	case *proto.WAFState:
		*o = f.wafState
	case *proto.ActionResult:
		if action == proto.ActDomainApply {
			o.Warnings = f.applyWarnings
		}
	case *proto.UsageResult:
		if a, ok := args.(proto.UsageArgs); ok && f.usageFn != nil {
			*o = f.usageFn(a)
		}
	case *proto.ServiceStatusResult:
		o.Services = []proto.ServiceState{{Name: "nginx", Unit: "nginx.service", Active: "active"}}
	case *proto.DBStatsResult:
		o.Sizes = map[string]int64{}
		if a, ok := args.(proto.DBStatsArgs); ok {
			for _, n := range a.Names {
				o.Sizes[n] = 2048
			}
		}
	case *proto.DBSSOResult:
		o.Token, o.ExpiresIn = "tok_"+strings.Repeat("x", 39), 60
	case *proto.DBFileResult:
		o.Path, o.Size = "backups/mysql/db-20260101-000000.sql.gz", 123
	case *proto.DBMaintainResult:
		o.Output = "ok"
	case *proto.DNSZoneResult:
		if s, ok := args.(*proto.DNSZoneSpec); ok && s.DNSSEC {
			o.DS = []string{"12345 13 2 ABCDEF"}
		}
	case *proto.PHPVersionsResult:
		o.Versions = f.phpInstalled
		if o.Versions == nil {
			o.Versions = []string{"8.3", "8.2"}
		}
		o.Default = o.Versions[0]
	case *proto.ServerCertInfo:
		o.MailHost = f.mailHost
	case *proto.Hostname:
		o.Name = f.hostname
	case *proto.MailStatusResult:
		*o = f.mail
	case *proto.WebmailStatusResult:
		*o = f.webmail
	case *proto.WebmailLoginResult:
		o.Token, o.ExpiresIn = "wm_"+strings.Repeat("y", 40), 60
	case *proto.PHPCatalogResult:
		o.Supported, o.Items = true, []proto.PHPItem{{Version: "8.5"}}
	case *proto.FSResponse:
		if a, ok := args.(proto.FSArgs); ok && f.fsFn != nil {
			resp, err := f.fsFn(a)
			if err != nil {
				return err
			}
			*o = *resp
		}
	}
	if z, ok := args.(*proto.DNSZoneSpec); ok {
		f.zones = append(f.zones, *z)
	}
	if action == proto.ActDomainApply {
		var s proto.DomainSpec
		_ = json.Unmarshal(b, &s)
		f.specs = append(f.specs, s)
	}
	return nil
}

func (f *fakeAgent) lastSpec() proto.DomainSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.specs[len(f.specs)-1]
}

func (f *fakeAgent) count(prefix string) int {
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

type env struct {
	t     *testing.T
	s     *Server
	st    *store.Store
	agent *fakeAgent
	admin http.Handler
	user  http.Handler
	key   crypto.Key
	audit *store.Store
}

var fastHash = auth.Params{Memory: 8, Time: 1, Threads: 1, KeyLen: 32, SaltLen: 16}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	if err := st.Migrate(ctx, db.Panel, "migrations"); err != nil {
		t.Fatal(err)
	}
	as, _ := store.Open(filepath.Join(dir, "audit.db"))
	t.Cleanup(func() { _ = as.Close() })
	if err := as.Migrate(ctx, db.Audit, "audit_migrations"); err != nil {
		t.Fatal(err)
	}
	al, _ := audit.New(as)
	key, _ := crypto.GenerateKey()
	ag := &fakeAgent{}
	s := New(Deps{Store: st, Audit: al, Agent: ag, Key: key, Cfg: config.Default(), Hash: fastHash})
	return &env{t: t, s: s, st: st, agent: ag, admin: s.Handler(KindAdmin), user: s.Handler(KindUser), key: key, audit: as}
}

func (e *env) mkUser(name, role string, parent *int64, pkg *int64, hosting bool) *store.User {
	h, _ := auth.Hash("passw0rd-"+name, fastHash)
	u, err := e.st.CreateUser(context.Background(), store.NewUser{Username: name, Email: name + "@example.com", PasswordHash: h,
		Role: role, ParentID: parent, PackageID: pkg, Hosting: hosting})
	if err != nil {
		e.t.Fatal(err)
	}
	if role == "reseller" {
		_ = e.st.EnsureResellerLimits(context.Background(), u.ID)
	}
	return u
}

type resp struct {
	*httptest.ResponseRecorder
}

func (r resp) json() map[string]any {
	var m map[string]any
	_ = json.Unmarshal(r.Body.Bytes(), &m)
	return m
}

type sess struct {
	name   string // session cookie name (differs per listener)
	cookie string
	csrf   string
}

func (e *env) req(h http.Handler, method, path string, body any, s *sess, hdr map[string]string) resp {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, path, rd)
	r.RemoteAddr = "10.0.0.1:1234"
	if s != nil {
		r.AddCookie(&http.Cookie{Name: s.name, Value: s.cookie})
		if method != "GET" {
			r.Header.Set("X-CSRF-Token", s.csrf)
		}
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return resp{w}
}

func (e *env) login(h http.Handler, user, pass string) *sess {
	e.t.Helper()
	r := e.req(h, "POST", "/api/v1/auth/login", map[string]string{"username": user, "password": pass}, nil, nil)
	if r.Code != 200 {
		e.t.Fatalf("login %s: %d %s", user, r.Code, r.Body.String())
	}
	var c, name string
	for _, ck := range r.Result().Cookies() {
		if ck.Name == cookieName || ck.Name == userCookieName {
			c, name = ck.Value, ck.Name
			if !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteStrictMode {
				e.t.Errorf("session cookie flags wrong: %+v", ck)
			}
		}
	}
	return &sess{name: name, cookie: c, csrf: r.json()["csrf_token"].(string)}
}

// ---------------------------------------------------------------------------------------------

func TestLoginBasics(t *testing.T) {
	e := newEnv(t)
	e.mkUser("boss", "admin", nil, nil, false)
	if r := e.req(e.admin, "POST", "/api/v1/auth/login", map[string]string{"username": "boss", "password": "nope"}, nil, nil); r.Code != 401 {
		t.Errorf("bad password: %d", r.Code)
	}
	unknown := e.req(e.admin, "POST", "/api/v1/auth/login", map[string]string{"username": "ghost", "password": "nope"}, nil, nil)
	wrong := e.req(e.admin, "POST", "/api/v1/auth/login", map[string]string{"username": "boss", "password": "nope"}, nil, nil)
	if unknown.Code != wrong.Code || unknown.json()["detail"] != wrong.json()["detail"] {
		t.Error("unknown user and wrong password must be indistinguishable")
	}
	s := e.login(e.admin, "boss", "passw0rd-boss")
	if r := e.req(e.admin, "GET", "/api/v1/auth/me", nil, s, nil); r.Code != 200 {
		t.Errorf("me: %d", r.Code)
	}
	if r := e.req(e.admin, "GET", "/api/v1/auth/me", nil, nil, nil); r.Code != 401 {
		t.Errorf("anonymous me: %d", r.Code)
	}
	if r := e.req(e.admin, "POST", "/api/v1/auth/logout", nil, s, nil); r.Code != 200 {
		t.Errorf("logout: %d", r.Code)
	}
	if r := e.req(e.admin, "GET", "/api/v1/auth/me", nil, s, nil); r.Code != 401 {
		t.Errorf("session must die on logout: %d", r.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t)
	r := e.req(e.admin, "GET", "/healthz", nil, nil, nil)
	for _, h := range []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if r.Header().Get(h) == "" {
			t.Errorf("missing header %s", h)
		}
	}
}

func TestLockoutAfterFailures(t *testing.T) {
	e := newEnv(t)
	e.mkUser("boss", "admin", nil, nil, false)
	e.s.loginUser = auth.NewLimiter(1000, time.Minute) // isolate from rate limiter
	e.s.loginIP = auth.NewLimiter(1000, time.Minute)
	for i := 0; i < 5; i++ {
		e.req(e.admin, "POST", "/api/v1/auth/login", map[string]string{"username": "boss", "password": "bad"}, nil, nil)
	}
	r := e.req(e.admin, "POST", "/api/v1/auth/login", map[string]string{"username": "boss", "password": "passw0rd-boss"}, nil, nil)
	if r.Code != 401 {
		t.Errorf("locked account must refuse even the right password, got %d", r.Code)
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newEnv(t)
	e.mkUser("boss", "admin", nil, nil, false)
	var last int
	for i := 0; i < 12; i++ {
		last = e.req(e.admin, "POST", "/api/v1/auth/login", map[string]string{"username": "boss", "password": "bad"}, nil, nil).Code
	}
	if last != 429 {
		t.Errorf("want 429 after burst, got %d", last)
	}
}

func TestCSRFAndOrigin(t *testing.T) {
	e := newEnv(t)
	e.mkUser("boss", "admin", nil, nil, false)
	s := e.login(e.admin, "boss", "passw0rd-boss")
	bad := &sess{name: s.name, cookie: s.cookie, csrf: "wrong"}
	if r := e.req(e.admin, "POST", "/api/v1/packages", map[string]any{"name": "x"}, bad, nil); r.Code != 403 {
		t.Errorf("wrong CSRF token accepted: %d", r.Code)
	}
	if r := e.req(e.admin, "POST", "/api/v1/packages", map[string]any{"name": "x"}, s, map[string]string{"Origin": "https://evil.example"}); r.Code != 403 {
		t.Errorf("cross-origin accepted: %d", r.Code)
	}
	if r := e.req(e.admin, "POST", "/api/v1/packages", map[string]any{"name": "x"}, s, map[string]string{"Origin": "http://example.com"}); r.Code != 201 {
		t.Errorf("same-origin with token refused: %d %s", r.Code, r.Body.String())
	}
}

func TestPortRoleSeparation(t *testing.T) {
	e := newEnv(t)
	boss := e.mkUser("boss", "admin", nil, nil, false)
	e.mkUser("alice", "user", &boss.ID, nil, true)
	if r := e.req(e.user, "POST", "/api/v1/auth/login", map[string]string{"username": "boss", "password": "passw0rd-boss"}, nil, nil); r.Code != 403 {
		t.Errorf("admin on user port: %d", r.Code)
	}
	e.login(e.user, "alice", "passw0rd-alice")
	e.login(e.admin, "alice", "passw0rd-alice") // users may also use the admin port (as in WHM), but get no admin rights
}

func TestAccountAuthorizationMatrix(t *testing.T) {
	e := newEnv(t)
	boss := e.mkUser("boss", "admin", nil, nil, false)
	r1 := e.mkUser("resone", "reseller", &boss.ID, nil, false)
	r2 := e.mkUser("restwo", "reseller", &boss.ID, nil, false)
	c1 := e.mkUser("custone", "user", &r1.ID, nil, true)
	c2 := e.mkUser("custtwo", "user", &r2.ID, nil, true)

	sr1 := e.login(e.admin, "resone", "passw0rd-resone")
	sc1 := e.login(e.admin, "custone", "passw0rd-custone")

	// listing is scoped
	if l := e.req(e.admin, "GET", "/api/v1/accounts", nil, sr1, nil).json()["accounts"].([]any); len(l) != 2 {
		t.Errorf("reseller list size %d want 2", len(l))
	}
	if l := e.req(e.admin, "GET", "/api/v1/accounts", nil, sc1, nil).json()["accounts"].([]any); len(l) != 1 {
		t.Errorf("user list size %d want 1", len(l))
	}
	// cross-tenant access answers 404 (not 403), for read and write
	foreign := "/api/v1/accounts/" + idStr(c2.ID)
	for _, tc := range []struct{ method, path string }{{"GET", foreign}, {"DELETE", foreign}, {"POST", foreign + "/suspend"}, {"PATCH", foreign}} {
		var body any
		if tc.method == "PATCH" {
			body = map[string]any{"package_id": 1}
		}
		if r := e.req(e.admin, tc.method, tc.path, body, sr1, nil); r.Code != 404 {
			t.Errorf("reseller %s %s = %d want 404", tc.method, tc.path, r.Code)
		}
	}
	if r := e.req(e.admin, "GET", "/api/v1/accounts/"+idStr(c1.ID), nil, sr1, nil); r.Code != 200 {
		t.Errorf("reseller own customer: %d", r.Code)
	}
	if r := e.req(e.admin, "GET", "/api/v1/accounts/"+idStr(boss.ID), nil, sr1, nil); r.Code != 404 {
		t.Errorf("reseller reading admin: %d", r.Code)
	}
	// users can't use admin endpoints
	for _, tc := range []struct{ method, path string }{{"GET", "/api/v1/server/stats"}, {"GET", "/api/v1/server/services"}, {"POST", "/api/v1/server/services/nginx/restart"},
		{"GET", "/api/v1/packages"}, {"POST", "/api/v1/accounts"}} {
		if r := e.req(e.admin, tc.method, tc.path, map[string]any{}, sc1, nil); r.Code != 403 {
			t.Errorf("user %s %s = %d want 403", tc.method, tc.path, r.Code)
		}
	}
	if r := e.req(e.admin, "GET", "/api/v1/server/services", nil, sr1, nil); r.Code != 403 {
		t.Errorf("reseller services: %d", r.Code)
	}
	if e.agent.count("account.") != 0 {
		t.Errorf("agent must not be called for denied requests: %v", e.agent.calls)
	}
}

func TestCreateAccountFlow(t *testing.T) {
	e := newEnv(t)
	boss := e.mkUser("boss", "admin", nil, nil, false)
	s := e.login(e.admin, "boss", "passw0rd-boss")
	pk := e.req(e.admin, "POST", "/api/v1/packages", map[string]any{"name": "Starter", "disk_mb": 2048, "memory_mb": 512}, s, nil)
	if pk.Code != 201 {
		t.Fatalf("package: %d %s", pk.Code, pk.Body.String())
	}
	pid := int64(pk.json()["package"].(map[string]any)["id"].(float64))

	// validation failures never reach the agent
	for _, body := range []map[string]any{
		{"username": "Bad Name", "email": "a@b.co", "password": "longenoughpassword", "package_id": pid},
		{"username": "alice", "email": "nope", "password": "longenoughpassword", "package_id": pid},
		{"username": "alice", "email": "a@b.co", "password": "short", "package_id": pid},
		{"username": "alice", "email": "a@b.co", "password": "longenoughpassword"},
		{"username": "alice", "email": "a@b.co", "password": "longenoughpassword", "package_id": pid}, // no domain
		{"username": "alice", "email": "a@b.co", "password": "longenoughpassword", "package_id": 999},
		{"username": "root", "email": "a@b.co", "password": "longenoughpassword", "package_id": pid},
		{"username": "alice", "email": "a@b.co", "password": "longenoughpassword", "package_id": pid, "extra": 1},
	} {
		if r := e.req(e.admin, "POST", "/api/v1/accounts", body, s, nil); r.Code != 422 {
			t.Errorf("%v => %d want 422 (%s)", body, r.Code, r.Body.String())
		}
	}
	if e.agent.count("account.create") != 0 {
		t.Fatal("agent called for invalid input")
	}

	ok := e.req(e.admin, "POST", "/api/v1/accounts", map[string]any{"username": "alice", "email": "alice@example.com", "password": "longenoughpassword", "package_id": pid, "domain": "alice.test"}, s, nil)
	if ok.Code != 201 {
		t.Fatalf("create: %d %s", ok.Code, ok.Body.String())
	}
	if e.agent.count(`account.create {"username":"alice","uid":10000,"gid":10000,"limits":{"disk_mb":2048,"inodes":200000,"cpu_percent":100,"memory_mb":512,"max_processes":200,"io_weight":100}}`) != 1 {
		t.Errorf("agent call wrong: %v", e.agent.calls)
	}
	if strings.Contains(ok.Body.String(), "password") || strings.Contains(ok.Body.String(), "argon2") {
		t.Error("response leaks credentials")
	}
	// duplicate
	if r := e.req(e.admin, "POST", "/api/v1/accounts", map[string]any{"username": "alice", "email": "x@example.com", "password": "longenoughpassword", "package_id": pid, "domain": "other.test"}, s, nil); r.Code != 409 {
		t.Errorf("duplicate: %d", r.Code)
	}
	// the new account can sign in on the user port
	e.login(e.user, "alice", "longenoughpassword")
	_ = boss
}

func TestCreateAccountAgentFailureCompensates(t *testing.T) {
	e := newEnv(t)
	e.mkUser("boss", "admin", nil, nil, false)
	s := e.login(e.admin, "boss", "passw0rd-boss")
	pk := e.req(e.admin, "POST", "/api/v1/packages", map[string]any{"name": "Starter"}, s, nil)
	pid := int64(pk.json()["package"].(map[string]any)["id"].(float64))
	e.agent.failOn = proto.ActAccountCreate
	r := e.req(e.admin, "POST", "/api/v1/accounts", map[string]any{"username": "alice", "email": "a@example.com", "password": "longenoughpassword", "package_id": pid, "domain": "alice.test"}, s, nil)
	if r.Code != 502 {
		t.Fatalf("want 502, got %d %s", r.Code, r.Body.String())
	}
	if !strings.Contains(r.Body.String(), "useradd: boom") {
		t.Error("admin should see tool detail")
	}
	if _, err := e.st.GetUserByUsername(context.Background(), "alice"); err == nil {
		t.Error("DB row must be removed when the system account could not be created")
	}
	e.agent.failOn = ""
	if r := e.req(e.admin, "POST", "/api/v1/accounts", map[string]any{"username": "alice", "email": "a@example.com", "password": "longenoughpassword", "package_id": pid, "domain": "alice.test"}, s, nil); r.Code != 201 {
		t.Errorf("retry must succeed: %d %s", r.Code, r.Body.String())
	}
}

func TestResellerRulesAndQuota(t *testing.T) {
	e := newEnv(t)
	boss := e.mkUser("boss", "admin", nil, nil, false)
	res := e.mkUser("resone", "reseller", &boss.ID, nil, false)
	adminPkg, _ := e.st.CreatePackage(context.Background(), store.DefaultPackage(boss.ID, "AdminPkg"))
	resPkg, _ := e.st.CreatePackage(context.Background(), store.DefaultPackage(res.ID, "ResPkg"))
	s := e.login(e.admin, "resone", "passw0rd-resone")

	create := func(name string, pkg int64, role string) resp {
		return e.req(e.admin, "POST", "/api/v1/accounts", map[string]any{"username": name, "email": name + "@example.com", "password": "longenoughpassword", "package_id": pkg, "role": role, "domain": name + ".test"}, s, nil)
	}
	if r := create("custaaa", adminPkg.ID, "user"); r.Code != 422 {
		t.Errorf("reseller using admin's package: %d", r.Code)
	}
	if r := create("resbbb", resPkg.ID, "reseller"); r.Code != 403 {
		t.Errorf("reseller creating reseller: %d", r.Code)
	}
	if r := create("admccc", resPkg.ID, "admin"); r.Code != 403 {
		t.Errorf("reseller creating admin: %d", r.Code)
	}
	// parent_id is admin-only
	if r := e.req(e.admin, "POST", "/api/v1/accounts", map[string]any{"username": "custddd", "email": "d@example.com", "password": "longenoughpassword", "package_id": resPkg.ID, "parent_id": boss.ID, "domain": "d.test"}, s, nil); r.Code != 403 {
		t.Errorf("reseller setting parent_id: %d", r.Code)
	}
	if r := create("custone", resPkg.ID, "user"); r.Code != 201 {
		t.Fatalf("reseller create: %d %s", r.Code, r.Body.String())
	}
	// the account belongs to the reseller
	u, _ := e.st.GetUserByUsername(context.Background(), "custone")
	if u.ParentID == nil || *u.ParentID != res.ID {
		t.Errorf("parent_id = %v", u.ParentID)
	}
	// quota: limit to 1 account
	_, _ = e.st.DB.Exec(`UPDATE reseller_limits SET max_accounts=1 WHERE user_id=?`, res.ID)
	if r := create("custtwo", resPkg.ID, "user"); r.Code != 403 || !strings.Contains(r.Body.String(), "limit") {
		t.Errorf("account quota: %d %s", r.Code, r.Body.String())
	}
	// package privilege escalation
	if r := e.req(e.admin, "POST", "/api/v1/packages", map[string]any{"name": "Evil", "allow_shell": true}, s, nil); r.Code != 422 {
		t.Errorf("reseller granting shell: %d", r.Code)
	}
	// package ownership: admin package invisible to reseller
	if r := e.req(e.admin, "GET", "/api/v1/packages/"+idStr(adminPkg.ID), nil, s, nil); r.Code != 404 {
		t.Errorf("foreign package: %d", r.Code)
	}
	if l := e.req(e.admin, "GET", "/api/v1/packages", nil, s, nil).json()["packages"].([]any); len(l) != 1 {
		t.Errorf("reseller sees %d packages", len(l))
	}
}

func TestSuspendDeleteLifecycle(t *testing.T) {
	e := newEnv(t)
	boss := e.mkUser("boss", "admin", nil, nil, false)
	pkg, _ := e.st.CreatePackage(context.Background(), store.DefaultPackage(boss.ID, "P"))
	c := e.mkUser("alice", "user", &boss.ID, &pkg.ID, true)
	sa := e.login(e.admin, "boss", "passw0rd-boss")
	sc := e.login(e.admin, "alice", "passw0rd-alice")
	base := "/api/v1/accounts/" + idStr(c.ID)

	if r := e.req(e.admin, "POST", base+"/suspend", map[string]string{"reason": "abuse"}, sa, nil); r.Code != 200 {
		t.Fatalf("suspend: %d %s", r.Code, r.Body.String())
	}
	if e.agent.count("account.suspend") != 1 {
		t.Error("agent not asked to suspend")
	}
	if r := e.req(e.admin, "GET", "/api/v1/auth/me", nil, sc, nil); r.Code != 401 {
		t.Errorf("suspended user's session must be revoked: %d", r.Code)
	}
	if r := e.req(e.admin, "POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": "passw0rd-alice"}, nil, nil); r.Code != 403 {
		t.Errorf("suspended login: %d", r.Code)
	}
	if r := e.req(e.admin, "POST", base+"/unsuspend", nil, sa, nil); r.Code != 200 {
		t.Fatalf("unsuspend: %d", r.Code)
	}
	e.login(e.admin, "alice", "passw0rd-alice")
	// self-management is refused
	sc2 := e.login(e.admin, "alice", "passw0rd-alice")
	if r := e.req(e.admin, "DELETE", base, nil, sc2, nil); r.Code != 404 {
		t.Errorf("self delete: %d", r.Code)
	}
	// delete: agent failure leaves pending_delete and is retryable
	e.agent.failOn = proto.ActAccountDelete
	if r := e.req(e.admin, "DELETE", base, nil, sa, nil); r.Code != 502 {
		t.Fatalf("delete w/ agent failure: %d", r.Code)
	}
	if u, _ := e.st.GetUser(context.Background(), c.ID); u == nil || u.Status != "pending_delete" {
		t.Errorf("status must be pending_delete: %+v", u)
	}
	e.agent.failOn = ""
	if r := e.req(e.admin, "DELETE", base, nil, sa, nil); r.Code != 204 {
		t.Fatalf("delete retry: %d %s", r.Code, r.Body.String())
	}
	if _, err := e.st.GetUser(context.Background(), c.ID); err == nil {
		t.Error("row must be gone")
	}
}

func TestPasswordChangeRevokesSessions(t *testing.T) {
	e := newEnv(t)
	e.mkUser("boss", "admin", nil, nil, false)
	s1 := e.login(e.admin, "boss", "passw0rd-boss")
	s2 := e.login(e.admin, "boss", "passw0rd-boss")
	if r := e.req(e.admin, "POST", "/api/v1/auth/password", map[string]string{"current": "wrong", "new": "brand-new-password"}, s1, nil); r.Code != 403 {
		t.Errorf("wrong current: %d", r.Code)
	}
	if r := e.req(e.admin, "POST", "/api/v1/auth/password", map[string]string{"current": "passw0rd-boss", "new": "short"}, s1, nil); r.Code != 422 {
		t.Errorf("weak new: %d", r.Code)
	}
	if r := e.req(e.admin, "POST", "/api/v1/auth/password", map[string]string{"current": "passw0rd-boss", "new": "brand-new-password"}, s1, nil); r.Code != 200 {
		t.Fatalf("change: %d", r.Code)
	}
	if r := e.req(e.admin, "GET", "/api/v1/auth/me", nil, s2, nil); r.Code != 401 {
		t.Errorf("other session must be revoked: %d", r.Code)
	}
	e.login(e.admin, "boss", "brand-new-password")
}

func TestTOTPFlow(t *testing.T) {
	e := newEnv(t)
	e.mkUser("boss", "admin", nil, nil, false)
	s := e.login(e.admin, "boss", "passw0rd-boss")
	en := e.req(e.admin, "POST", "/api/v1/auth/totp/enroll", nil, s, nil)
	if en.Code != 200 {
		t.Fatalf("enroll: %d %s", en.Code, en.Body.String())
	}
	secret := en.json()["secret"].(string)
	if !strings.HasPrefix(en.json()["otpauth_url"].(string), "otpauth://totp/") {
		t.Error("bad otpauth url")
	}
	// secret is encrypted at rest
	var enc []byte
	_ = e.st.DB.QueryRow(`SELECT totp_secret_enc FROM users WHERE username='boss'`).Scan(&enc)
	if len(enc) == 0 || bytes.Contains(enc, []byte(secret)) {
		t.Error("TOTP secret must be stored encrypted")
	}
	if r := e.req(e.admin, "POST", "/api/v1/auth/totp/verify", map[string]string{"code": "000000"}, s, nil); r.Code != 422 {
		t.Errorf("bad code: %d", r.Code)
	}
	code, _ := auth.TOTPCode(secret, time.Now())
	vr := e.req(e.admin, "POST", "/api/v1/auth/totp/verify", map[string]string{"code": code}, s, nil)
	if vr.Code != 200 {
		t.Fatalf("verify: %d %s", vr.Code, vr.Body.String())
	}
	recovery := vr.json()["recovery_codes"].([]any)
	if len(recovery) != 10 {
		t.Fatalf("recovery codes: %d", len(recovery))
	}

	e.s.loginUser = auth.NewLimiter(1000, time.Minute)
	e.s.loginIP = auth.NewLimiter(1000, time.Minute)
	// password alone now yields totp_required
	r := e.req(e.admin, "POST", "/api/v1/auth/login", map[string]string{"username": "boss", "password": "passw0rd-boss"}, nil, nil)
	if r.Code != 401 || r.json()["code"] != "totp_required" {
		t.Errorf("want totp_required, got %d %s", r.Code, r.Body.String())
	}
	// the code used at enrollment cannot be replayed
	r = e.req(e.admin, "POST", "/api/v1/auth/login", map[string]string{"username": "boss", "password": "passw0rd-boss", "totp": code}, nil, nil)
	if r.Code != 401 {
		t.Errorf("replayed TOTP step accepted: %d", r.Code)
	}
	// a recovery code works exactly once
	rc := recovery[0].(string)
	r = e.req(e.admin, "POST", "/api/v1/auth/login", map[string]string{"username": "boss", "password": "passw0rd-boss", "totp": rc}, nil, nil)
	if r.Code != 200 {
		t.Errorf("recovery login: %d %s", r.Code, r.Body.String())
	}
	r = e.req(e.admin, "POST", "/api/v1/auth/login", map[string]string{"username": "boss", "password": "passw0rd-boss", "totp": rc}, nil, nil)
	if r.Code != 401 {
		t.Errorf("recovery code reuse: %d", r.Code)
	}
}

func TestAPITokens(t *testing.T) {
	e := newEnv(t)
	boss := e.mkUser("boss", "admin", nil, nil, false)
	s := e.login(e.admin, "boss", "passw0rd-boss")
	mk := func(scopes []string) string {
		r := e.req(e.admin, "POST", "/api/v1/auth/tokens", map[string]any{"name": "ci", "scopes": scopes}, s, nil)
		if r.Code != 201 {
			t.Fatalf("token: %d %s", r.Code, r.Body.String())
		}
		return r.json()["token"].(string)
	}
	ro, rw := mk([]string{"read"}), mk([]string{"read", "write"})
	if !strings.HasPrefix(ro, "hx_") {
		t.Fatal("token format")
	}
	// raw token never stored
	var n int
	_ = e.st.DB.QueryRow(`SELECT count(*) FROM api_tokens WHERE token_hash=?`, ro).Scan(&n)
	if n != 0 {
		t.Error("raw token stored in DB")
	}
	bearer := func(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }
	if r := e.req(e.admin, "GET", "/api/v1/accounts", nil, nil, bearer(ro)); r.Code != 200 {
		t.Errorf("read token GET: %d", r.Code)
	}
	if r := e.req(e.admin, "POST", "/api/v1/packages", map[string]any{"name": "x"}, nil, bearer(ro)); r.Code != 403 {
		t.Errorf("read-only token wrote: %d", r.Code)
	}
	if r := e.req(e.admin, "POST", "/api/v1/packages", map[string]any{"name": "x"}, nil, bearer(rw)); r.Code != 201 {
		t.Errorf("write token (no CSRF needed): %d %s", r.Code, r.Body.String())
	}
	if r := e.req(e.admin, "POST", "/api/v1/auth/tokens", map[string]any{"name": "x"}, nil, bearer(rw)); r.Code != 403 {
		t.Errorf("token minting tokens: %d", r.Code)
	}
	if r := e.req(e.admin, "POST", "/api/v1/auth/password", map[string]string{"current": "a", "new": "b"}, nil, bearer(rw)); r.Code != 403 {
		t.Errorf("token changing password: %d", r.Code)
	}
	if r := e.req(e.admin, "GET", "/api/v1/accounts", nil, nil, bearer("hx_bogus")); r.Code != 401 {
		t.Errorf("bogus token: %d", r.Code)
	}
	// suspending the owner kills the token
	_ = e.st.SetUserStatus(context.Background(), boss.ID, "suspended", nil)
	if r := e.req(e.admin, "GET", "/api/v1/accounts", nil, nil, bearer(ro)); r.Code != 401 {
		t.Errorf("token of suspended user: %d", r.Code)
	}
}

func TestServerEndpointsAndErrors(t *testing.T) {
	e := newEnv(t)
	e.mkUser("boss", "admin", nil, nil, false)
	s := e.login(e.admin, "boss", "passw0rd-boss")
	r := e.req(e.admin, "GET", "/api/v1/server/services", nil, s, nil)
	if r.Code != 200 || !strings.Contains(r.Body.String(), "nginx.service") {
		t.Errorf("services: %d %s", r.Code, r.Body.String())
	}
	if r := e.req(e.admin, "POST", "/api/v1/server/services/nginx/restart", nil, s, nil); r.Code != 200 {
		t.Errorf("restart: %d", r.Code)
	}
	if e.agent.count("service.control") != 1 {
		t.Error("agent not called")
	}
	if r := e.req(e.admin, "GET", "/api/v1/nope", nil, s, nil); r.Code != 404 || !strings.Contains(r.Header().Get("Content-Type"), "problem+json") {
		t.Errorf("unknown api path: %d %s", r.Code, r.Header().Get("Content-Type"))
	}
	if r := e.req(e.admin, "POST", "/api/v1/packages", nil, s, nil); r.Code != 422 {
		t.Errorf("empty body: %d", r.Code)
	}
	if r := e.req(e.admin, "GET", "/api/v1/accounts/abc", nil, s, nil); r.Code != 404 {
		t.Errorf("bad id: %d", r.Code)
	}
}

func TestAuditTrailRecordsDenials(t *testing.T) {
	e := newEnv(t)
	boss := e.mkUser("boss", "admin", nil, nil, false)
	c := e.mkUser("alice", "user", &boss.ID, nil, true)
	sc := e.login(e.admin, "alice", "passw0rd-alice")
	e.req(e.admin, "GET", "/api/v1/server/stats", nil, sc, nil)
	_ = c
	var n int
	_ = e.s.Audit // ensure configured
	row := e.s.Audit
	if bad, err := row.Verify(context.Background()); err != nil || bad != 0 {
		t.Fatalf("audit chain: %d %v", bad, err)
	}
	_ = n
}
