package api

import (
	"fmt"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestCronJobs(t *testing.T) {
	w := newWebFix(t)
	_, _ = w.st.DB.Exec(`UPDATE packages SET max_cron=2 WHERE id=?`, w.pkg.ID)
	add := func(schedule, command string) resp {
		return w.req(w.admin, "POST", "/api/v1/cron-jobs", map[string]string{"schedule": schedule, "command": command}, w.sc, nil)
	}
	last := func() string {
		for i := len(w.agent.calls) - 1; i >= 0; i-- {
			if strings.HasPrefix(w.agent.calls[i], "cron.sync") {
				return w.agent.calls[i]
			}
		}
		return ""
	}
	for _, bad := range [][2]string{{"61 * * * *", "true"}, {"* * * * *", ""}, {"* * * * *", "a\nb"}} {
		if r := add(bad[0], bad[1]); r.Code != 422 {
			t.Errorf("%q: %d", bad, r.Code)
		}
	}
	r := add("0  3 * * *", "echo one")
	if r.Code != 201 || !strings.Contains(last(), `"schedule":"0 3 * * *","command":"echo one"`) {
		t.Fatalf("create: %d %s %s", r.Code, r.Body.String(), last())
	}
	id := fmt.Sprint(int64(r.json()["job"].(map[string]any)["id"].(float64)))
	add("*/5 * * * *", "echo two")
	if r := add("* * * * *", "echo three"); r.Code != 403 {
		t.Errorf("quota: %d", r.Code)
	}
	// pausing removes the job from the published set
	if r := w.req(w.admin, "PATCH", "/api/v1/cron-jobs/"+id, map[string]any{"enabled": false}, w.sc, nil); r.Code != 200 || strings.Contains(last(), "echo one") {
		t.Errorf("pause: %d %s", r.Code, last())
	}
	w.mkUser("bobby", "user", &w.boss.ID, &w.pkg.ID, true)
	sb := w.login(w.admin, "bobby", "passw0rd-bobby")
	if r := w.req(w.admin, "DELETE", "/api/v1/cron-jobs/"+id, nil, sb, nil); r.Code != 404 {
		t.Errorf("another customer: %d", r.Code)
	}
	// suspension stops every job
	w.req(w.admin, "POST", "/api/v1/accounts/"+idStr(w.alice.ID)+"/suspend", map[string]string{"reason": "x"}, w.sa, nil)
	if !strings.Contains(last(), `"jobs":[]`) {
		t.Errorf("suspended account keeps jobs: %s", last())
	}
	w.req(w.admin, "POST", "/api/v1/accounts/"+idStr(w.alice.ID)+"/unsuspend", nil, w.sa, nil)
	sc := w.login(w.admin, "alice", "passw0rd-alice")
	w.agent.failOn = proto.ActCronSync
	if r := w.req(w.admin, "DELETE", "/api/v1/cron-jobs/"+id, nil, sc, nil); r.Code != 502 {
		t.Errorf("failing agent: %d", r.Code)
	}
	w.agent.failOn = ""
	if l := w.req(w.admin, "GET", "/api/v1/cron-jobs", nil, sc, nil).json()["jobs"].([]any); len(l) != 2 {
		t.Errorf("a failed delete lost the job: %d", len(l))
	}
}
