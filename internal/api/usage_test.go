package api

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/proto"
)

func usageOf(t *testing.T, r resp) (disk, bw map[string]any) {
	t.Helper()
	if r.Code != 200 {
		t.Fatalf("usage: %d %s", r.Code, r.Body.String())
	}
	u := r.json()["usage"].(map[string]any)
	return u["disk"].(map[string]any), u["bandwidth"].(map[string]any)
}

func TestUsageRefreshAndReport(t *testing.T) {
	w := newWebFix(t)
	if r := w.createDomain(map[string]any{"name": "example.com", "type": "primary"}, w.sc, ""); r.Code != 201 {
		t.Fatalf("domain: %d %s", r.Code, r.Body.String())
	}
	if r := w.req(w.admin, "POST", "/api/v1/databases", map[string]string{"name": "shop"}, w.sc, nil); r.Code != 201 {
		t.Fatalf("db: %d %s", r.Code, r.Body.String())
	}
	today := time.Now().UTC().Format("2006-01-02")
	month := today[:7]
	var seen []proto.UsageCursor
	w.agent.usageFn = func(a proto.UsageArgs) proto.UsageResult {
		var out proto.UsageResult
		if a.Disk {
			out.Disk = &proto.UsageDisk{FilesBytes: 5000, MailBytes: 700, Inodes: 12}
		}
		for _, c := range a.Logs {
			seen = append(seen, c)
			l := proto.UsageLog{UsageCursor: proto.UsageCursor{Domain: c.Domain, Head: "h", Offset: c.Offset + 100}}
			if c.Offset < 200 { // two pieces of new traffic, the first one cut off
				l.Days = map[string]int64{today: 1000, "2001-01-01": 5}
				l.More = c.Offset == 0
			}
			out.Logs = append(out.Logs, l)
		}
		return out
	}
	one := fmt.Sprintf("/api/v1/accounts/%d/usage", w.alice.ID)

	disk, bw := usageOf(t, w.req(w.admin, "POST", one+"/refresh", nil, w.sc, nil))
	if disk["files_bytes"] != 5000.0 || disk["mail_bytes"] != 700.0 || disk["databases_bytes"] != 2048.0 ||
		disk["total_bytes"] != 7048.0 || disk["inodes"] != 12.0 || disk["limit_mb"] != float64(w.pkg.DiskMB) || disk["measured_at"] == nil {
		t.Errorf("disk: %v", disk)
	}
	if bw["bytes"] != 2000.0 || bw["month"] != month || bw["limit_mb"] != float64(w.pkg.BandwidthMB) {
		t.Errorf("bandwidth: %v", bw)
	}
	if len(seen) != 2 || seen[1].Offset != 100 || seen[1].Head != "h" {
		t.Errorf("the next call must continue from the stored cursor: %+v", seen)
	}

	// hourly collection adds nothing twice
	w.s.collectUsage(context.Background())
	_, bw = usageOf(t, w.req(w.admin, "GET", one, nil, w.sa, nil))
	if bw["bytes"] != 2000.0 {
		t.Errorf("counted twice: %v", bw)
	}
	_, old := usageOf(t, w.req(w.admin, "GET", one+"?month=2001-01", nil, w.sa, nil))
	if old["bytes"] != 10.0 || len(old["days"].([]any)) != 1 {
		t.Errorf("earlier month: %v", old)
	}
	if r := w.req(w.admin, "GET", one+"?month=x", nil, w.sa, nil); r.Code != 422 {
		t.Errorf("bad month: %d", r.Code)
	}
}

func TestUsageListIsScoped(t *testing.T) {
	w := newWebFix(t)
	res := w.mkUser("resel", "reseller", &w.boss.ID, nil, false)
	w.mkUser("bobby", "user", &res.ID, &w.pkg.ID, true)
	sr := w.login(w.admin, "resel", "passw0rd-resel")
	names := func(s *sess) []string {
		r := w.req(w.admin, "GET", "/api/v1/usage", nil, s, nil)
		if r.Code != 200 {
			t.Fatalf("list: %d %s", r.Code, r.Body.String())
		}
		var out []string
		for _, a := range r.json()["accounts"].([]any) {
			out = append(out, a.(map[string]any)["username"].(string))
		}
		return out
	}
	if got := fmt.Sprint(names(w.sa)); got != "[alice bobby]" {
		t.Errorf("admin sees hosting accounts: %s", got)
	}
	if got := fmt.Sprint(names(sr)); got != "[bobby]" {
		t.Errorf("reseller: %s", got)
	}
	if got := fmt.Sprint(names(w.sc)); got != "[alice]" {
		t.Errorf("customer: %s", got)
	}
	if r := w.req(w.admin, "GET", fmt.Sprintf("/api/v1/accounts/%d/usage", w.alice.ID), nil, sr, nil); r.Code != 404 {
		t.Errorf("foreign usage: %d", r.Code)
	}
	if r := w.req(w.admin, "GET", fmt.Sprintf("/api/v1/accounts/%d/usage", w.boss.ID), nil, w.sa, nil); r.Code != 422 {
		t.Errorf("an account without hosting: %d", r.Code)
	}
}

func TestUsageRefreshIsThrottledForCustomers(t *testing.T) {
	w := newWebFix(t)
	w.agent.usageFn = func(a proto.UsageArgs) proto.UsageResult {
		time.Sleep(100 * time.Millisecond)
		return proto.UsageResult{Disk: &proto.UsageDisk{FilesBytes: 1}}
	}
	path := fmt.Sprintf("/api/v1/accounts/%d/usage/refresh", w.alice.ID)
	var wg sync.WaitGroup
	for range 5 { // clicks arriving together must not queue five scans of the disk
		wg.Go(func() { w.req(w.admin, "POST", path, nil, w.sc, nil) })
	}
	wg.Wait()
	if n := w.agent.count(proto.ActUsageCollect); n != 1 {
		t.Errorf("a customer's refreshes measured %d times", n)
	}
	w.req(w.admin, "POST", path, nil, w.sa, nil)
	if n := w.agent.count(proto.ActUsageCollect); n != 2 {
		t.Errorf("an administrator may measure at any time: %d", n)
	}
}
