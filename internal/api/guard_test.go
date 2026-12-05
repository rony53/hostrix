package api

import (
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestGuardsAreForAdministrators(t *testing.T) {
	w := newWebFix(t)
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/v1/server/guards"}, {"POST", "/api/v1/server/guards/install"},
		{"POST", "/api/v1/server/guards/fail2ban/power"}, {"PUT", "/api/v1/server/guards/fail2ban"},
		{"PUT", "/api/v1/server/guards/modsecurity"},
	} {
		if r := w.req(w.admin, c.method, c.path, map[string]any{}, w.sc, nil); r.Code != 403 && r.Code != 404 {
			t.Errorf("customer %s %s: %d", c.method, c.path, r.Code)
		}
	}
	for _, c := range w.agent.calls {
		if strings.HasPrefix(c, "guard.") {
			t.Fatalf("a refused request reached the agent: %s", c)
		}
	}
}

func TestInstallingAGuard(t *testing.T) {
	w := newWebFix(t)
	post := func(body map[string]any) resp {
		return w.req(w.admin, "POST", "/api/v1/server/guards/install", body, w.sa, nil)
	}
	if r := post(map[string]any{"tool": "fail2ban", "password": "wrong"}); r.Code != 403 {
		t.Errorf("wrong password: %d", r.Code)
	}
	if r := post(map[string]any{"tool": "apache", "password": "passw0rd-boss"}); r.Code != 422 {
		t.Errorf("unknown tool: %d", r.Code)
	}
	// CrowdSec reports attacks to its makers: the administrator has to agree
	if r := post(map[string]any{"tool": "crowdsec", "password": "passw0rd-boss"}); r.Code != 422 {
		t.Errorf("crowdsec without consent: %d", r.Code)
	}
	if len(agentCalls(w, proto.ActGuardInstall)) != 0 {
		t.Fatalf("calls: %v", w.agent.calls)
	}
	if r := post(map[string]any{"tool": "crowdsec", "password": "passw0rd-boss", "share_signals": true}); r.Code != 200 {
		t.Fatalf("install: %d %s", r.Code, r.Body.String())
	}
	if c := agentCalls(w, proto.ActGuardInstall); len(c) != 1 || c[0] != `{"tool":"crowdsec"}` {
		t.Errorf("agent: %v", c)
	}
}

func TestGuardSettings(t *testing.T) {
	w := newWebFix(t)
	do := func(method, path string, body map[string]any) int {
		return w.req(w.admin, method, "/api/v1/server/guards"+path, body, w.sa, nil).Code
	}
	if c := do("PUT", "/fail2ban", map[string]any{"ban_minutes": 0, "find_minutes": 10, "max_retry": 5}); c != 422 {
		t.Errorf("bad fail2ban: %d", c)
	}
	if c := do("PUT", "/fail2ban", map[string]any{"ban_minutes": 30, "find_minutes": 10, "max_retry": 5, "ignore": []string{"198.51.100.1"}}); c != 200 {
		t.Errorf("fail2ban: %d", c)
	}
	if c := do("PUT", "/modsecurity", map[string]any{"mode": "maybe"}); c != 422 {
		t.Errorf("bad waf: %d", c)
	}
	if c := do("PUT", "/modsecurity", map[string]any{"mode": "block", "excluded_hosts": []string{"a.example.com"}, "disabled_rules": []int{942100}}); c != 200 {
		t.Errorf("waf: %d", c)
	}
	if c := do("POST", "/crowdsec/power", map[string]any{"on": false}); c != 200 {
		t.Errorf("power: %d", c)
	}
	if got := agentCalls(w, proto.ActGuardControl); len(got) != 1 || got[0] != `{"tool":"crowdsec","on":false}` {
		t.Errorf("agent: %v", got)
	}
}
