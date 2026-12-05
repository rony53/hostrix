package api

import (
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func agentCalls(w *webFix, action string) []string {
	var out []string
	for _, c := range w.agent.calls {
		if rest, ok := strings.CutPrefix(c, action+" "); ok {
			out = append(out, rest)
		}
	}
	return out
}

func TestFirewallIsForAdministratorsInTheBrowser(t *testing.T) {
	w := newWebFix(t)
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/v1/server/firewall"}, {"PUT", "/api/v1/server/firewall"},
		{"POST", "/api/v1/server/firewall/confirm"}, {"POST", "/api/v1/server/firewall/revert"},
		{"POST", "/api/v1/server/firewall/blocks"}, {"DELETE", "/api/v1/server/firewall/blocks"},
	} {
		if r := w.req(w.admin, c.method, c.path, map[string]any{"cidr": "203.0.113.1"}, w.sc, nil); r.Code != 403 && r.Code != 404 {
			t.Errorf("customer %s %s: %d", c.method, c.path, r.Code)
		}
	}
	if len(w.agent.calls) > 0 {
		for _, c := range w.agent.calls {
			if strings.HasPrefix(c, "firewall.") {
				t.Fatalf("a refused request reached the agent: %s", c)
			}
		}
	}
}

func TestFirewallChanges(t *testing.T) {
	w := newWebFix(t)
	if r := w.req(w.admin, "GET", "/api/v1/server/firewall", nil, w.sa, nil); r.Code != 200 {
		t.Fatalf("status: %d %s", r.Code, r.Body.String())
	}
	bad := map[string]any{"enabled": true, "closed_services": []string{"ssh"}, "rules": []any{}}
	if r := w.req(w.admin, "PUT", "/api/v1/server/firewall", bad, w.sa, nil); r.Code != 422 {
		t.Errorf("closing SSH: %d", r.Code)
	}
	good := map[string]any{"enabled": true, "closed_services": []string{"ftp"},
		"rules": []any{map[string]any{"action": "allow", "protocol": "tcp", "port_from": 8080, "port_to": 8080}}}
	if r := w.req(w.admin, "PUT", "/api/v1/server/firewall", good, w.sa, nil); r.Code != 200 {
		t.Fatalf("set: %d %s", r.Code, r.Body.String())
	}
	if c := agentCalls(w, proto.ActFirewallSet); len(c) != 1 || !strings.Contains(c[0], `"port_from":8080`) {
		t.Errorf("agent: %v", c)
	}
	for _, op := range []string{"confirm", "revert"} {
		if r := w.req(w.admin, "POST", "/api/v1/server/firewall/"+op, nil, w.sa, nil); r.Code != 200 {
			t.Errorf("%s: %d %s", op, r.Code, r.Body.String())
		}
	}
}

func TestBlockingAnAddress(t *testing.T) {
	w := newWebFix(t)
	post := func(body map[string]any) resp {
		return w.req(w.admin, "POST", "/api/v1/server/firewall/blocks", body, w.sa, nil)
	}
	if r := post(map[string]any{"cidr": "not-an-address"}); r.Code != 422 {
		t.Errorf("bad address: %d", r.Code)
	}
	// the administrator's own address comes from the connection, never from the request
	if r := post(map[string]any{"cidr": "203.0.113.50", "protect": "10.0.0.1"}); r.Code != 422 {
		t.Errorf("client-chosen protect: %d", r.Code)
	}
	if r := post(map[string]any{"cidr": "203.0.113.50", "reason": "scanner", "minutes": 30}); r.Code != 200 {
		t.Fatalf("block: %d %s", r.Code, r.Body.String())
	}
	c := agentCalls(w, proto.ActFirewallBlock)
	if len(c) != 1 || !strings.Contains(c[0], `"cidr":"203.0.113.50/32"`) || !strings.Contains(c[0], `"protect":"`) {
		t.Errorf("agent: %v", c)
	}
	if r := w.req(w.admin, "DELETE", "/api/v1/server/firewall/blocks", map[string]any{"cidr": "203.0.113.50/32"}, w.sa, nil); r.Code != 200 {
		t.Errorf("unblock: %d %s", r.Code, r.Body.String())
	}
}
