package api

import (
	"strings"
	"testing"
)

func TestUpdateIsAdminOnlyAndNeedsPassword(t *testing.T) {
	w := newWebFix(t)
	body := func(pw string) map[string]string { return map[string]string{"version": "9.9.9", "password": pw} }
	if r := w.req(w.admin, "GET", "/api/v1/server/update", nil, w.sa, nil); r.Code != 200 {
		t.Fatalf("admin check: %d %s", r.Code, r.Body.String())
	}
	w.mkUser("resupd", "reseller", &w.boss.ID, nil, false)
	sr := w.login(w.admin, "resupd", "passw0rd-resupd")
	if r := w.req(w.admin, "POST", "/api/v1/server/update", body("passw0rd-resupd"), sr, nil); r.Code != 403 {
		t.Errorf("reseller: %d", r.Code)
	}
	if r := w.req(w.admin, "GET", "/api/v1/server/update", nil, w.sc, nil); r.Code != 403 {
		t.Errorf("customer: %d", r.Code)
	}
	before := w.agent.count("system.update.apply")
	if r := w.req(w.admin, "POST", "/api/v1/server/update", body("wrong-password-123"), w.sa, nil); r.Code != 403 || !strings.Contains(r.Body.String(), "password") {
		t.Errorf("wrong password: %d %s", r.Code, r.Body.String())
	}
	if w.agent.count("system.update.apply") != before {
		t.Error("update started without the password")
	}
	pw := "passw0rd-" + w.boss.Username
	if r := w.req(w.admin, "POST", "/api/v1/server/update", body(pw), w.sa, nil); r.Code != 202 {
		t.Errorf("admin: %d %s", r.Code, r.Body.String())
	}
	if w.agent.count(`system.update.apply {"version":"9.9.9"}`) != 1 {
		t.Errorf("calls: %v", w.agent.calls)
	}
}
