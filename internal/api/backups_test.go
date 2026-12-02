package api

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestBackups(t *testing.T) {
	w := newWebFix(t)
	w.agent.fsFn = func(a proto.FSArgs) (*proto.FSResponse, error) {
		if a.Req.Op == "list" && a.Req.Path == "." {
			return &proto.FSResponse{Entries: []proto.FSEntry{{Name: "domains", Type: "dir"}, {Name: "backups", Type: "dir"}}}, nil
		}
		if a.Req.Op == "list" {
			return &proto.FSResponse{Entries: []proto.FSEntry{{Name: "files.tar.gz", Type: "file", Size: 700}, {Name: "db.sql.gz", Type: "file", Size: 300}}}, nil
		}
		return &proto.FSResponse{}, nil
	}
	w.req(w.admin, "POST", "/api/v1/databases", map[string]string{"name": "shop"}, w.sc, nil)
	count := func(sub string) int {
		n := 0
		for _, c := range w.agent.calls {
			if strings.Contains(c, sub) {
				n++
			}
		}
		return n
	}
	r := w.req(w.admin, "POST", "/api/v1/backups", map[string]bool{"files": true, "databases": true}, w.sc, nil)
	if r.Code != 201 {
		t.Fatalf("create: %d %s", r.Code, r.Body.String())
	}
	b := r.json()["backup"].(map[string]any)
	if b["status"] != "succeeded" || b["size_bytes"].(float64) != 1000 {
		t.Errorf("run: %v", b)
	}
	if count(`"op":"archive"`) != 1 || count(`"paths":["domains"]`) != 1 ||count(`db.dump`) != 1 || count(`/db-alice_shop.sql.gz`) != 1 {
		t.Errorf("calls: %v", w.agent.calls)
	}
	id := fmt.Sprint(int64(b["id"].(float64)))
	if r := w.req(w.admin, "POST", "/api/v1/backups", map[string]bool{}, w.sc, nil); r.Code != 422 {
		t.Errorf("empty backup: %d", r.Code)
	}
	if r := w.req(w.admin, "POST", "/api/v1/backups/"+id+"/restore", map[string]bool{"files": true, "databases": true}, w.sc, nil); r.Code != 200 || count(`"op":"extract"`) != 1 || count("db.import") != 1 {
		t.Errorf("restore: %d %s %v", r.Code, r.Body.String(), w.agent.calls)
	}
	w.mkUser("bobby", "user", &w.boss.ID, &w.pkg.ID, true)
	sb := w.login(w.admin, "bobby", "passw0rd-bobby")
	for _, m := range []string{"DELETE", "POST"} {
		path := "/api/v1/backups/" + id
		if m == "POST" {
			path += "/restore"
		}
		if r := w.req(w.admin, m, path, map[string]bool{"files": true}, sb, nil); r.Code != 404 {
			t.Errorf("another customer %s: %d", m, r.Code)
		}
	}
	// a failing step is recorded, not lost
	w.agent.failOn = proto.ActDBDump
	if r := w.req(w.admin, "POST", "/api/v1/backups", map[string]bool{"databases": true}, w.sc, nil); r.Code != 502 {
		t.Errorf("failure: %d", r.Code)
	}
	w.agent.failOn = ""
	runs, _ := w.st.ListBackups(context.Background(), w.alice.ID)
	if len(runs) != 2 || runs[0].Status != "failed" || runs[0].Error == nil {
		t.Fatalf("runs: %+v", runs)
	}
	// schedule: validation, one run per period, only old scheduled backups are pruned
	for _, bad := range []map[string]any{{"frequency": "hourly", "keep": 1, "files": true}, {"frequency": "daily", "keep": 0, "files": true}, {"frequency": "daily", "keep": 1}} {
		if r := w.req(w.admin, "PUT", "/api/v1/backups/schedule", bad, w.sc, nil); r.Code != 422 {
			t.Errorf("%v: %d", bad, r.Code)
		}
	}
	if r := w.req(w.admin, "PUT", "/api/v1/backups/schedule", map[string]any{"frequency": "daily", "keep": 1, "files": true}, w.sc, nil); r.Code != 200 {
		t.Fatalf("schedule: %d %s", r.Code, r.Body.String())
	}
	now := time.Now()
	for _, at := range []time.Time{now, now.Add(time.Hour), now.Add(25 * time.Hour)} {
		time.Sleep(5 * time.Millisecond) // backup folders are named by time
		w.s.runDueBackups(context.Background(), w.boss, at)
	}
	runs, _ = w.st.ListBackups(context.Background(), w.alice.ID)
	scheduled, manual := 0, 0
	for _, x := range runs {
		if x.Kind == "scheduled" {
			scheduled++
		} else {
			manual++
		}
	}
	if scheduled != 1 || manual != 2 {
		t.Errorf("after two periods with keep=1: scheduled=%d manual=%d", scheduled, manual)
	}
	if r := w.req(w.admin, "DELETE", "/api/v1/backups/"+id, nil, w.sc, nil); r.Code != 204 {
		t.Errorf("delete: %d %s", r.Code, r.Body.String())
	}
}
