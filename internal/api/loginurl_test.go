package api

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

func (e *env) mkToken(h *sess, scopes ...string) string {
	e.t.Helper()
	r := e.req(e.admin, "POST", "/api/v1/auth/tokens", map[string]any{"name": "t", "scopes": scopes}, h, nil)
	if r.Code != 201 {
		e.t.Fatalf("token %v: %d %s", scopes, r.Code, r.Body.String())
	}
	return r.json()["token"].(string)
}

func bearer(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }

// linkToken returns the secret carried in the fragment of a login URL.
func linkToken(t *testing.T, r resp) string {
	t.Helper()
	if r.Code != 201 {
		t.Fatalf("login-url: %d %s", r.Code, r.Body.String())
	}
	u, err := url.Parse(r.json()["url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "https" || u.Host != "example.com:2083" || u.Path != "/login-link" || u.RawQuery != "" || len(u.Fragment) < 32 {
		t.Fatalf("url must point at the customer port and keep the secret in the fragment: %s", u)
	}
	return u.Fragment
}

func TestLoginURLSignsInCustomerOnce(t *testing.T) {
	w := newWebFix(t)
	path := fmt.Sprintf("/api/v1/accounts/%d/login-url", w.alice.ID)
	secret := linkToken(t, w.req(w.admin, "POST", path, nil, nil, bearer(w.mkToken(w.sa, "login"))))

	var n int
	_ = w.st.DB.QueryRow(`SELECT count(*) FROM login_links WHERE token_hash=?`, secret).Scan(&n)
	if n != 0 {
		t.Error("raw link secret stored")
	}

	r := w.req(w.user, "POST", "/api/v1/auth/login-link", map[string]string{"token": secret}, nil, nil)
	if r.Code != 200 {
		t.Fatalf("exchange: %d %s", r.Code, r.Body.String())
	}
	var s *sess
	for _, c := range r.Result().Cookies() {
		if c.Name == userCookieName {
			s = &sess{name: c.Name, cookie: c.Value, csrf: r.json()["csrf_token"].(string)}
		}
	}
	if s == nil {
		t.Fatal("no customer session cookie")
	}
	me := w.req(w.user, "GET", "/api/v1/auth/me", nil, s, nil).json()
	if me["user"].(map[string]any)["username"] != "alice" || me["impersonating"] != true {
		t.Errorf("me: %v", me)
	}
	if r := w.req(w.user, "POST", "/api/v1/auth/login-link", map[string]string{"token": secret}, nil, nil); r.Code != 401 {
		t.Errorf("a link works once: %d", r.Code)
	}

	// a session obtained through a link must not be able to plant lasting access
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/v1/auth/tokens", map[string]any{"name": "x"}},
		{"DELETE", "/api/v1/auth/tokens/1", nil},
		{"POST", "/api/v1/auth/password", map[string]string{"current": "a", "new": "b"}},
		{"POST", "/api/v1/auth/totp/enroll", nil},
		{"POST", "/api/v1/auth/totp/verify", map[string]string{"code": "000000"}},
		{"POST", "/api/v1/auth/totp/disable", map[string]string{"password": "x"}},
	} {
		if r := w.req(w.user, c.method, c.path, c.body, s, nil); r.Code != 403 {
			t.Errorf("%s %s while signed in by link: %d %s", c.method, c.path, r.Code, r.Body.String())
		}
	}
}

func TestLoginURLExpiryOriginAndSuspension(t *testing.T) {
	w := newWebFix(t)
	path := fmt.Sprintf("/api/v1/accounts/%d/login-url", w.alice.ID)
	exchange := func(secret string, hdr map[string]string) int {
		return w.req(w.user, "POST", "/api/v1/auth/login-link", map[string]string{"token": secret}, nil, hdr).Code
	}

	secret := linkToken(t, w.req(w.admin, "POST", path, nil, w.sa, nil))
	if c := exchange(secret, map[string]string{"Origin": "https://evil.test"}); c != 403 {
		t.Errorf("cross-origin exchange: %d", c)
	}
	if _, err := w.st.DB.Exec(`UPDATE login_links SET expires_at='2000-01-01T00:00:00.000Z'`); err != nil {
		t.Fatal(err)
	}
	if c := exchange(secret, nil); c != 401 {
		t.Errorf("expired link: %d", c)
	}

	secret = linkToken(t, w.req(w.admin, "POST", path, nil, w.sa, nil))
	if err := w.st.SetUserStatus(context.Background(), w.alice.ID, "suspended", nil); err != nil {
		t.Fatal(err)
	}
	if c := exchange(secret, nil); c != 401 {
		t.Errorf("link of an account suspended meanwhile: %d", c)
	}
	if r := w.req(w.admin, "POST", path, nil, w.sa, nil); r.Code != 409 {
		t.Errorf("link for a suspended account: %d", r.Code)
	}
	if c := exchange("nonsense", nil); c != 401 {
		t.Errorf("unknown link: %d", c)
	}
}

func TestLoginURLPermissions(t *testing.T) {
	w := newWebFix(t)
	res := w.mkUser("resel", "reseller", &w.boss.ID, nil, false)
	bob := w.mkUser("bobby", "user", &res.ID, &w.pkg.ID, true)
	sr := w.login(w.admin, "resel", "passw0rd-resel")
	path := func(id int64) string { return fmt.Sprintf("/api/v1/accounts/%d/login-url", id) }
	post := func(id int64, s *sess, h map[string]string) int {
		return w.req(w.admin, "POST", path(id), nil, s, h).Code
	}

	if c := post(w.alice.ID, nil, bearer(w.mkToken(w.sa, "read", "write"))); c != 403 {
		t.Errorf("a write token without the login scope: %d", c)
	}
	loginOnly := w.mkToken(w.sa, "login")
	if r := w.req(w.admin, "GET", "/api/v1/accounts", nil, nil, bearer(loginOnly)); r.Code != 403 {
		t.Errorf("the login scope grants nothing else: %d", r.Code)
	}
	if c := post(bob.ID, w.sc, nil); c != 403 && c != 404 {
		t.Errorf("a customer cannot make links for somebody else: %d", c)
	}
	if c := post(w.boss.ID, w.sa, nil); c != 404 && c != 403 {
		t.Errorf("not for yourself: %d", c)
	}
	if c := post(res.ID, w.sa, nil); c != 422 {
		t.Errorf("only customer accounts: %d", c)
	}
	if c := post(w.alice.ID, sr, nil); c != 404 {
		t.Errorf("reseller reaching a foreign customer: %d", c)
	}
	if c := post(bob.ID, sr, nil); c != 201 {
		t.Errorf("reseller own customer: %d", c)
	}
	if _, err := w.st.DB.Exec(`UPDATE reseller_limits SET can_impersonate=0 WHERE user_id=?`, res.ID); err != nil {
		t.Fatal(err)
	}
	if c := post(bob.ID, sr, nil); c != 403 {
		t.Errorf("reseller without the right to sign in as customers: %d", c)
	}
	r := w.req(w.admin, "POST", "/api/v1/auth/tokens", map[string]any{"name": "x", "scopes": []string{"login"}}, w.sc, nil)
	if r.Code != 422 || !strings.Contains(r.Body.String(), "login") {
		t.Errorf("a customer token cannot have the login scope: %d %s", r.Code, r.Body.String())
	}
}

func TestCustomerMakesALoginLinkForThemselves(t *testing.T) {
	w := newWebFix(t)
	path := fmt.Sprintf("/api/v1/accounts/%d/login-url", w.alice.ID)

	secret := linkToken(t, w.req(w.admin, "POST", path, nil, w.sc, nil))
	r := w.req(w.user, "POST", "/api/v1/auth/login-link", map[string]string{"token": secret}, nil, nil)
	if r.Code != 200 {
		t.Fatalf("exchange: %d %s", r.Code, r.Body.String())
	}
	var s *sess
	for _, c := range r.Result().Cookies() {
		if c.Name == userCookieName {
			s = &sess{name: c.Name, cookie: c.Value, csrf: r.json()["csrf_token"].(string)}
		}
	}
	if s == nil {
		t.Fatal("no customer session cookie")
	}
	// a link must not breed further links or lasting access
	for _, p := range []string{path, "/api/v1/auth/tokens"} {
		if r := w.req(w.user, "POST", p, map[string]any{"name": "x"}, s, nil); r.Code != 403 {
			t.Errorf("%s from a link session: %d %s", p, r.Code, r.Body.String())
		}
	}
	// an API token is less than a session: it may not turn itself into one
	tok := w.mkToken(w.sc, "read", "write")
	if r := w.req(w.admin, "POST", path, nil, nil, bearer(tok)); r.Code != 403 {
		t.Errorf("own link with an API token: %d %s", r.Code, r.Body.String())
	}
}

func TestLoginLinksCanBeDeletedByWhoeverMadeThem(t *testing.T) {
	w := newWebFix(t)
	path := fmt.Sprintf("/api/v1/accounts/%d/login-url", w.alice.ID)
	del := func(s *sess, h map[string]string) float64 {
		t.Helper()
		r := w.req(w.admin, "DELETE", path, nil, s, h)
		if r.Code != 200 {
			t.Fatalf("delete: %d %s", r.Code, r.Body.String())
		}
		return r.json()["deleted"].(float64)
	}
	exchange := func(secret string) int {
		return w.req(w.user, "POST", "/api/v1/auth/login-link", map[string]string{"token": secret}, nil, nil).Code
	}
	mine := linkToken(t, w.req(w.admin, "POST", path, nil, w.sc, nil))
	first := linkToken(t, w.req(w.admin, "POST", path, nil, w.sa, nil))
	second := linkToken(t, w.req(w.admin, "POST", path, nil, w.sa, nil))

	if n := del(nil, bearer(w.mkToken(w.sa, "login"))); n != 2 {
		t.Errorf("the administrator's links: %v", n)
	}
	for _, s := range []string{first, second} {
		if c := exchange(s); c != 401 {
			t.Errorf("a deleted link still works: %d", c)
		}
	}
	if c := exchange(mine); c != 200 {
		t.Errorf("the customer's own link was deleted by somebody else: %d", c)
	}
	if n := del(w.sc, nil); n != 0 {
		t.Errorf("a used link counted: %v", n)
	}
	own := linkToken(t, w.req(w.admin, "POST", path, nil, w.sc, nil))
	if n := del(w.sc, nil); n != 1 || exchange(own) != 401 {
		t.Errorf("own link: %v", n)
	}
	if r := w.req(w.admin, "DELETE", path, nil, nil, bearer(w.mkToken(w.sa, "read", "write"))); r.Code != 403 {
		t.Errorf("without the login scope: %d", r.Code)
	}
}

func TestLoginURLExpiryCanBeChosen(t *testing.T) {
	w := newWebFix(t)
	path := fmt.Sprintf("/api/v1/accounts/%d/login-url", w.alice.ID)
	exchange := func(secret string) int {
		return w.req(w.user, "POST", "/api/v1/auth/login-link", map[string]string{"token": secret}, nil, nil).Code
	}
	make := func(minutes int) (string, resp) {
		r := w.req(w.admin, "POST", path, map[string]any{"expires_in_minutes": minutes}, w.sc, nil)
		return linkToken(t, r), r
	}
	links := func() []any {
		t.Helper()
		r := w.req(w.admin, "GET", path, nil, w.sc, nil)
		if r.Code != 200 {
			t.Fatalf("list: %d %s", r.Code, r.Body.String())
		}
		return r.json()["links"].([]any)
	}

	forever, r := make(0)
	if v, ok := r.json()["expires_at"]; !ok || v != nil {
		t.Errorf("a link without expiry: %v", r.json())
	}
	day, rd := make(24 * 60)
	if at := rd.json()["expires_at"].(string); at < time.Now().Add(23*time.Hour).UTC().Format("2006-01-02T15:04") {
		t.Errorf("one day: %s", at)
	}
	got := links()
	if len(got) != 2 || got[1].(map[string]any)["expires_at"] != nil || strings.Contains(fmt.Sprint(got), forever) {
		t.Fatalf("list: %v", got)
	}
	// deleting one leaves the other
	if r := w.req(w.admin, "DELETE", path+"?link="+rd.json()["id"].(string), nil, w.sc, nil); r.json()["deleted"] != float64(1) {
		t.Errorf("delete one: %s", r.Body.String())
	}
	if c := exchange(day); c != 401 {
		t.Errorf("deleted link: %d", c)
	}
	if c := exchange(forever); c != 200 {
		t.Errorf("lasting link: %d", c)
	}
	if c := exchange(forever); c != 401 {
		t.Errorf("a lasting link still works only once: %d", c)
	}

	for _, bad := range []int{-1, 525601} {
		if r := w.req(w.admin, "POST", path, map[string]any{"expires_in_minutes": bad}, w.sc, nil); r.Code != 422 {
			t.Errorf("%d minutes: %d", bad, r.Code)
		}
	}
	tok := bearer(w.mkToken(w.sa, "login"))
	for _, m := range []int{0, 60} {
		if r := w.req(w.admin, "POST", path, map[string]any{"expires_in_minutes": m}, nil, tok); r.Code != 403 {
			t.Errorf("an API token asking for %d minutes: %d", m, r.Code)
		}
	}

	// signing out everywhere takes the waiting links with it
	pending, _ := make(0)
	if err := w.st.DeleteUserSessions(context.Background(), w.alice.ID); err != nil {
		t.Fatal(err)
	}
	if c := exchange(pending); c != 401 {
		t.Errorf("a link survived signing out everywhere: %d", c)
	}
}

func TestLastingLoginURLEndsWithTheResellersRight(t *testing.T) {
	w := newWebFix(t)
	res := w.mkUser("resel", "reseller", &w.boss.ID, nil, false)
	bob := w.mkUser("bobby", "user", &res.ID, &w.pkg.ID, true)
	sr := w.login(w.admin, "resel", "passw0rd-resel")
	if _, err := w.st.DB.Exec(`INSERT OR REPLACE INTO reseller_limits(user_id,can_impersonate) VALUES (?,1)`, res.ID); err != nil {
		t.Fatal(err)
	}
	secret := linkToken(t, w.req(w.admin, "POST", fmt.Sprintf("/api/v1/accounts/%d/login-url", bob.ID), map[string]any{"expires_in_minutes": 0}, sr, nil))
	if _, err := w.st.DB.Exec(`UPDATE reseller_limits SET can_impersonate=0 WHERE user_id=?`, res.ID); err != nil {
		t.Fatal(err)
	}
	if r := w.req(w.user, "POST", "/api/v1/auth/login-link", map[string]string{"token": secret}, nil, nil); r.Code != 401 {
		t.Errorf("the reseller lost the right to sign in as customers: %d", r.Code)
	}
}
