package api

import (
	"net/http"
	"testing"
)

// A browser sends both ports' cookies to both ports; neither session may displace the other.
func TestAdminAndUserSessionsDoNotCollide(t *testing.T) {
	w := newWebFix(t)
	cust := w.login(w.user, "alice", "passw0rd-alice")
	if cust.name != userCookieName || w.sa.name != cookieName {
		t.Fatalf("cookie names: user=%q admin=%q", cust.name, w.sa.name)
	}
	both := map[string]string{"Cookie": cookieName + "=" + w.sa.cookie + "; " + userCookieName + "=" + cust.cookie}
	r := w.req(w.admin, "GET", "/api/v1/auth/me", nil, nil, both)
	if r.Code != http.StatusOK || r.json()["user"].(map[string]any)["username"] != "boss" {
		t.Errorf("admin port: %d %s", r.Code, r.Body.String())
	}
	r = w.req(w.user, "GET", "/api/v1/auth/me", nil, nil, both)
	if r.Code != http.StatusOK || r.json()["user"].(map[string]any)["username"] != "alice" {
		t.Errorf("user port: %d %s", r.Code, r.Body.String())
	}
}
