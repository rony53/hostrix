package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestNodeApps(t *testing.T) {
	w := newWebFix(t)
	_, _ = w.st.DB.Exec(`UPDATE packages SET max_apps=2 WHERE id=?`, w.pkg.ID)
	dom := domID(w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""))
	last := func(prefix string) string {
		for i := len(w.agent.calls) - 1; i >= 0; i-- {
			if strings.HasPrefix(w.agent.calls[i], prefix) {
				return w.agent.calls[i]
			}
		}
		return ""
	}
	add := func(body map[string]any) resp { return w.req(w.admin, "POST", "/api/v1/apps", body, w.sc, nil) }
	for _, bad := range []map[string]any{
		{"name": "Bad Name", "app_root": "apps/a", "startup_file": "a.js"}, {"name": "a", "app_root": "../bobby", "startup_file": "a.js"},
		{"name": "a", "app_root": "apps/a", "startup_file": "a.sh"}, {"name": "a", "app_root": "apps/a", "startup_file": "a.js", "env": map[string]string{"PORT": "1"}},
		{"name": "a", "app_root": "apps/a", "startup_file": "a.js", "domain_id": 999},
	} {
		if r := add(bad); r.Code != 422 {
			t.Errorf("%v: %d", bad, r.Code)
		}
	}
	r := add(map[string]any{"name": "api", "app_root": "apps/api", "startup_file": "server.js", "domain_id": dom, "env": map[string]string{"API_KEY": "s3cret-value"}})
	if r.Code != 201 || r.json()["app"].(map[string]any)["port"].(float64) != 20000 {
		t.Fatalf("create: %d %s", r.Code, r.Body.String())
	}
	id := fmt.Sprint(int64(r.json()["app"].(map[string]any)["id"].(float64)))
	enc, _ := w.st.AppEnv(context.Background(), 1)
	if strings.Contains(string(enc["API_KEY"]), "s3cret") {
		t.Error("environment value stored in clear")
	}
	if r := add(map[string]any{"name": "two", "app_root": "apps/two", "startup_file": "a.js", "domain_id": dom}); r.Code != 422 {
		t.Errorf("domain used twice: %d", r.Code)
	}
	w.agent.fsFn = func(a proto.FSArgs) (*proto.FSResponse, error) {
		return nil, &proto.Error{Code: proto.CodeNotFound, Message: "no such file or directory"}
	}
	if r := w.req(w.admin, "POST", "/api/v1/apps/"+id+"/start", nil, w.sc, nil); r.Code != 422 || !strings.Contains(r.Body.String(), "~/apps/api/server.js") || last("app.sync") != "" {
		t.Errorf("start without the startup file: %d %s", r.Code, r.Body.String())
	}
	w.agent.fsFn = nil
	if r := w.req(w.admin, "POST", "/api/v1/apps/"+id+"/start", nil, w.sc, nil); r.Code != 200 {
		t.Fatalf("start: %d %s", r.Code, r.Body.String())
	}
	if !strings.Contains(last("app.sync"), `"port":20000,"env":{"API_KEY":"s3cret-value"}`) || !strings.Contains(last("domain.apply"), `"proxy_port":20000`) {
		t.Errorf("start published: %s | %s", last("app.sync"), last("domain.apply"))
	}
	if l := w.req(w.admin, "GET", "/api/v1/apps", nil, w.sc, nil); strings.Contains(l.Body.String(), "s3cret") || !strings.Contains(l.Body.String(), "API_KEY") {
		t.Errorf("list: %s", l.Body.String())
	}
	if r := w.req(w.admin, "POST", "/api/v1/apps/"+id+"/stop", nil, w.sc, nil); r.Code != 200 || !strings.Contains(last("app.sync"), `"apps":[]`) || !strings.Contains(last("domain.apply"), `"proxy_port":0`) {
		t.Errorf("stop: %d %s", r.Code, last("domain.apply"))
	}
	w.agent.failOn = proto.ActAppSync
	if r := w.req(w.admin, "POST", "/api/v1/apps/"+id+"/start", nil, w.sc, nil); r.Code != 502 {
		t.Errorf("failing start: %d", r.Code)
	}
	w.agent.failOn = ""
	if a, _ := w.st.GetApp(context.Background(), 1); a.Status != "stopped" {
		t.Errorf("failed start left %s", a.Status)
	}
	w.mkUser("bobby", "user", &w.boss.ID, &w.pkg.ID, true)
	sb := w.login(w.admin, "bobby", "passw0rd-bobby")
	for _, op := range []string{"start", "logs", "install"} {
		if r := w.req(w.admin, "POST", "/api/v1/apps/"+id+"/"+op, nil, sb, nil); r.Code != 404 {
			t.Errorf("another customer %s: %d", op, r.Code)
		}
	}
	if r := w.req(w.admin, "DELETE", "/api/v1/apps/"+id, nil, w.sc, nil); r.Code != 204 {
		t.Errorf("delete: %d %s", r.Code, r.Body.String())
	}
}
