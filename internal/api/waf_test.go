package api

import (
	"fmt"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestWAFPerDomain(t *testing.T) {
	w := newWebFix(t)
	w.agent.wafState = proto.WAFState{Installed: true, Mode: "block"}
	id := domID(w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""))
	put := func(s *sess, id int64, on bool) resp {
		return w.req(w.admin, "PUT", fmt.Sprintf("/api/v1/domains/%d/waf", id), map[string]any{"enabled": on}, s, nil)
	}
	list := func(s *sess, q string) map[string]any {
		r := w.req(w.admin, "GET", "/api/v1/waf"+q, nil, s, nil)
		if r.Code != 200 {
			t.Fatalf("list: %d %s", r.Code, r.Body.String())
		}
		return r.json()
	}
	enabled := func(v map[string]any) bool { return v["domains"].([]any)[0].(map[string]any)["enabled"].(bool) }

	if v := list(w.sc, ""); v["installed"] != true || v["mode"] != "block" || !enabled(v) {
		t.Fatalf("a new domain is protected: %v", v)
	}
	if r := put(w.sc, id, false); r.Code != 200 {
		t.Fatalf("customer switches off: %d %s", r.Code, r.Body.String())
	}
	if !w.agent.lastSpec().WAFOff || enabled(list(w.sc, "")) {
		t.Errorf("not switched off: %+v", w.agent.lastSpec())
	}
	if r := put(w.sa, id, true); r.Code != 200 || w.agent.lastSpec().WAFOff {
		t.Errorf("administrator switches on again: %d", r.Code)
	}
	if v := list(w.sa, fmt.Sprintf("?account_id=%d", w.alice.ID)); !enabled(v) {
		t.Errorf("administrator view: %v", v)
	}
	// a change the web server refuses is not remembered
	w.agent.failOn = proto.ActDomainApply
	if r := put(w.sc, id, false); r.Code == 200 {
		t.Error("accepted although the web server refused")
	}
	w.agent.failOn = ""
	if !enabled(list(w.sc, "")) {
		t.Error("a failed change was kept")
	}
}

func TestWAFPerDomainLimits(t *testing.T) {
	w := newWebFix(t)
	id := domID(w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""))
	alias := domID(w.createDomain(map[string]any{"name": "pointer.com", "type": "alias", "parent_id": id}, w.sc, ""))
	other := w.mkUser("mallory", "user", &w.boss.ID, &w.pkg.ID, true)
	sm := w.login(w.admin, other.Username, "passw0rd-mallory")
	put := func(s *sess, id int64, on bool) int {
		return w.req(w.admin, "PUT", fmt.Sprintf("/api/v1/domains/%d/waf", id), map[string]any{"enabled": on}, s, nil).Code
	}
	if c := put(w.sc, id, false); c != 409 {
		t.Errorf("nothing to switch off without ModSecurity: %d", c)
	}
	w.agent.wafState = proto.WAFState{Installed: true, Mode: "detect"}
	if c := put(sm, id, false); c != 403 && c != 404 {
		t.Errorf("another customer's domain: %d", c)
	}
	if c := put(w.sc, alias, false); c != 422 {
		t.Errorf("alias: %d", c)
	}
}
