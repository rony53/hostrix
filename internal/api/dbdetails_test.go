package api

import (
	"fmt"
	"testing"
)

func TestDatabaseDetailsAndExportFormat(t *testing.T) {
	w := newWebFix(t)
	w.req(w.admin, "POST", "/api/v1/databases", map[string]string{"name": "shop"}, w.sc, nil)
	list := w.req(w.admin, "GET", "/api/v1/databases", nil, w.sc, nil).json()
	if _, ok := list["server"]; !ok {
		t.Errorf("list: %v", list)
	}
	id := fmt.Sprint(int64(list["databases"].([]any)[0].(map[string]any)["id"].(float64)))
	if r := w.req(w.admin, "GET", "/api/v1/databases/"+id, nil, w.sc, nil); r.Code != 200 || w.agent.count("db.details") < 2 {
		t.Errorf("details: %d %s", r.Code, r.Body.String())
	}
	if r := w.req(w.admin, "POST", "/api/v1/databases/"+id+"/export?format=sql", nil, w.sc, nil); r.Code != 200 {
		t.Errorf("export: %d", r.Code)
	}
	plain := false
	for _, c := range w.agent.calls {
		plain = plain || c == `db.dump {"owner":{"username":"alice","uid":10000,"gid":10000},"name":"alice_shop","plain":true}`
	}
	if !plain {
		t.Errorf("plain export not requested: %v", w.agent.calls)
	}
	w.mkUser("bobby", "user", &w.boss.ID, &w.pkg.ID, true)
	sb := w.login(w.admin, "bobby", "passw0rd-bobby")
	if r := w.req(w.admin, "GET", "/api/v1/databases/"+id, nil, sb, nil); r.Code != 404 {
		t.Errorf("another customer: %d", r.Code)
	}
}
