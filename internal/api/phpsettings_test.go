package api

import (
	"strings"
	"testing"
)

func TestPHPPolicy(t *testing.T) {
	w := newWebFix(t)
	id := domID(w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""))
	own := "/api/v1/domains/" + idStr(id) + "/php"
	put := func(s *sess, path string, body any) resp { return w.req(w.admin, "PUT", path, body, s, nil) }
	lastApply := func() string {
		for i := len(w.agent.calls) - 1; i >= 0; i-- {
			if strings.HasPrefix(w.agent.calls[i], "domain.apply") {
				return w.agent.calls[i]
			}
		}
		return ""
	}

	// a customer stays within the built-in limits
	if r := put(w.sc, own, map[string]any{"settings": map[string]string{"upload_max_filesize": "64M", "memory_limit": "256M"}}); r.Code != 200 {
		t.Fatalf("own settings: %d %s", r.Code, r.Body.String())
	}
	for _, bad := range []map[string]string{{"memory_limit": "4G"}, {"upload_max_filesize": "300M"}, {"max_execution_time": "0"}, {"max_execution_time": "9999"}} {
		if r := put(w.sc, own, map[string]any{"settings": bad}); r.Code != 422 {
			t.Errorf("%v: %d", bad, r.Code)
		}
	}
	// only an administrator sets the server policy, and it cannot promise more than the server can do
	if r := put(w.sc, "/api/v1/server/php-settings", map[string]any{"defaults": map[string]string{}}); r.Code != 403 {
		t.Errorf("customer: %d", r.Code)
	}
	for _, bad := range []map[string]any{
		{"limits": map[string]string{"upload_max_filesize": "1G"}},
		{"limits": map[string]string{"display_errors": "On"}},
		{"defaults": map[string]string{"memory_limit": "1G"}},
		{"defaults": map[string]string{"auto_prepend_file": "/etc/passwd"}},
	} {
		if r := put(w.sa, "/api/v1/server/php-settings", bad); r.Code != 422 {
			t.Errorf("%v: %d", bad, r.Code)
		}
	}
	r := put(w.sa, "/api/v1/server/php-settings", map[string]any{"defaults": map[string]string{"max_input_vars": "5000"}, "limits": map[string]string{"memory_limit": "128M"}})
	if r.Code != 200 || r.json()["applied"].(float64) != 1 {
		t.Fatalf("policy: %d %s", r.Code, r.Body.String())
	}
	got := lastApply()
	// the default reaches the site, its own value wins, and a now-excessive value is clamped
	for _, want := range []string{`"max_input_vars":"5000"`, `"upload_max_filesize":"64M"`, `"memory_limit":"128M"`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if r := w.req(w.admin, "GET", "/api/v1/php/settings", nil, w.sc, nil); r.Code != 200 || r.json()["limits"].(map[string]any)["memory_limit"] != "128M" {
		t.Errorf("customer view: %d %s", r.Code, r.Body.String())
	}
}
