package api

import (
	"strings"
	"testing"

	"github.com/ronbd/ronbd/internal/proto"
)

func TestPHPVersionAdministration(t *testing.T) {
	w := newWebFix(t)
	if r := w.req(w.admin, "GET", "/api/v1/server/php", nil, w.sc, nil); r.Code != 403 && r.Code != 404 {
		t.Errorf("user list: %d", r.Code)
	}
	r := w.req(w.admin, "GET", "/api/v1/server/php", nil, w.sa, nil)
	if r.Code != 200 || r.json()["default"] != "8.3" || r.json()["repo_added"] != false {
		t.Fatalf("list: %d %s", r.Code, r.Body.String())
	}

	post := func(body map[string]any, s *sess) resp {
		return w.req(w.admin, "POST", "/api/v1/server/php/install", body, s, nil)
	}
	good := map[string]any{"version": "8.5", "password": "passw0rd-boss", "accept_repository": true}
	if r := post(good, w.sc); r.Code != 403 && r.Code != 404 {
		t.Errorf("user install: %d", r.Code)
	}
	if r := post(map[string]any{"version": "8.5", "password": "wrong", "accept_repository": true}, w.sa); r.Code != 403 {
		t.Errorf("wrong password: %d", r.Code)
	}
	if r := post(map[string]any{"version": "8.5", "password": "passw0rd-boss"}, w.sa); r.Code != 422 {
		t.Errorf("repository not accepted: %d %s", r.Code, r.Body.String())
	}
	if r := post(map[string]any{"version": "5.6", "password": "passw0rd-boss", "accept_repository": true}, w.sa); r.Code != 422 {
		t.Errorf("unknown version: %d %s", r.Code, r.Body.String())
	}
	for _, c := range w.agent.calls {
		if strings.HasPrefix(c, proto.ActPHPInstall) {
			t.Fatalf("a refused request reached the agent: %s", c)
		}
	}
	if r := post(good, w.sa); r.Code != 202 {
		t.Fatalf("install: %d %s", r.Code, r.Body.String())
	}

	// installing a newer version must not change what new domains get
	w.agent.phpInstalled = []string{"8.5", "8.3", "8.2"}
	if r := w.req(w.admin, "GET", "/api/v1/server/php", nil, w.sa, nil); r.json()["default"] != "8.3" {
		t.Errorf("default drifted: %s", r.Body.String())
	}
	d := w.createDomain(map[string]any{"name": "one.com", "type": "primary"}, w.sc, "")
	if d.Code != 201 || d.json()["domain"].(map[string]any)["php_version"] != "8.3" {
		t.Errorf("new domain: %d %s", d.Code, d.Body.String())
	}

	put := func(v string, s *sess) resp {
		return w.req(w.admin, "PUT", "/api/v1/server/php/default", map[string]any{"version": v}, s, nil)
	}
	if r := put("7.4", w.sa); r.Code != 422 {
		t.Errorf("default not installed: %d", r.Code)
	}
	if r := put("8.5", w.sc); r.Code != 403 && r.Code != 404 {
		t.Errorf("user default: %d", r.Code)
	}
	if r := put("8.5", w.sa); r.Code != 200 {
		t.Fatalf("default: %d %s", r.Code, r.Body.String())
	}
	if r := w.req(w.admin, "GET", "/api/v1/php/versions", nil, w.sc, nil); r.json()["default"] != "8.5" {
		t.Errorf("user sees: %s", r.Body.String())
	}
}
