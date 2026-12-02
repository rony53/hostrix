package api

import "testing"

func TestAdminResetsAccountPassword(t *testing.T) {
	w := newWebFix(t)
	url := "/api/v1/accounts/" + idStr(w.alice.ID) + "/password"
	body := map[string]any{"password": "a-brand-new-password"}

	// the customer cannot use it on itself, nor can another customer
	if r := w.req(w.admin, "POST", url, body, w.sc, nil); r.Code == 204 {
		t.Errorf("self: %d", r.Code)
	}
	w.mkUser("bobby", "user", &w.boss.ID, &w.pkg.ID, true)
	sb := w.login(w.admin, "bobby", "passw0rd-bobby")
	if r := w.req(w.admin, "POST", url, body, sb, nil); r.Code != 404 && r.Code != 403 {
		t.Errorf("another customer: %d", r.Code)
	}
	// a reseller reaches only its own customers
	w.mkUser("resx", "reseller", &w.boss.ID, nil, false)
	sr := w.login(w.admin, "resx", "passw0rd-resx")
	if r := w.req(w.admin, "POST", url, body, sr, nil); r.Code != 404 {
		t.Errorf("foreign reseller: %d", r.Code)
	}
	if r := w.req(w.admin, "POST", url, map[string]any{"password": "short"}, w.sa, nil); r.Code != 422 {
		t.Errorf("weak password: %d", r.Code)
	}
	if r := w.req(w.admin, "POST", url, body, w.sa, nil); r.Code != 204 {
		t.Fatalf("admin: %d %s", r.Code, r.Body.String())
	}
	// signed out everywhere; only the new password works
	if r := w.req(w.admin, "GET", "/api/v1/auth/me", nil, w.sc, nil); r.Code != 401 {
		t.Errorf("old session survived: %d", r.Code)
	}
	login := func(pw string) int {
		return w.req(w.admin, "POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": pw}, nil, nil).Code
	}
	if login("passw0rd-alice") == 200 || login("a-brand-new-password") != 200 {
		t.Error("password was not replaced")
	}
}
