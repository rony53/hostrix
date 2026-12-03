package api

import (
	"net/http"
	"testing"
)

// An administrator at the customer door is told where the right one is, but only with the right password.
func TestWrongPortSignInNamesTheAdminPort(t *testing.T) {
	e := newEnv(t)
	e.mkUser("boss", "admin", nil, nil, false)
	e.s.Cfg.API.AdminListen = "0.0.0.0:9443"
	try := func(pass string) resp {
		return e.req(e.user, "POST", "/api/v1/auth/login", map[string]string{"username": "boss", "password": pass}, nil, nil)
	}
	r := try("passw0rd-boss")
	if r.Code != http.StatusForbidden || r.json()["code"] != "wrong_port" || r.json()["admin_port"] != "9443" {
		t.Errorf("right password: %d %s", r.Code, r.Body.String())
	}
	if r := try("not-the-password"); r.json()["admin_port"] != nil {
		t.Errorf("wrong password: %d %s", r.Code, r.Body.String())
	}
}
