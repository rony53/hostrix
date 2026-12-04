package api

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/hostrix/hostrix/internal/sysinfo"
)

func TestLiveUsageShowsOnlyAccountsTheCallerMaySee(t *testing.T) {
	f := newRsFix(t)
	if r := f.req(f.admin, "GET", "/api/v1/usage/live", nil, f.sa, nil); r.Code != 503 {
		t.Fatalf("without a sampler: %d", r.Code)
	}
	_, reseller := f.reseller("rita", f.plan(map[string]any{"name": "Live", "max_accounts": 3}))

	r := f.req(f.admin, "GET", "/api/v1/accounts/"+fmt.Sprint(f.alice.ID), nil, f.sa, nil)
	if r.Code != 200 {
		t.Fatalf("alice: %d %s", r.Code, r.Body.String())
	}
	root := t.TempDir()
	dir := filepath.Join(root, "42")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"stat":   "42 (node) S 1 1 1 0 -1 0 0 0 0 0 5 5 0 0 20 0 1 0 7 0 0\n",
		"status": fmt.Sprintf("Uid:\t%d\t0\t0\t0\nRssAnon:\t2048 kB\n", *f.alice.UID),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f.s.Sampler = sysinfo.NewSamplerAt(root)
	f.s.Sampler.Sample()

	list := func(r resp) []any {
		t.Helper()
		if r.Code != 200 {
			t.Fatalf("live usage: %d %s", r.Code, r.Body.String())
		}
		return r.json()["accounts"].([]any)
	}
	all := list(f.req(f.admin, "GET", "/api/v1/usage/live", nil, f.sa, nil))
	if len(all) != 1 {
		t.Fatalf("admin sees %v", all)
	}
	a := all[0].(map[string]any)
	if a["username"] != "alice" || a["memory_bytes"].(float64) != 2048*1024 || a["processes"].(float64) != 1 {
		t.Errorf("alice: %v", a)
	}
	if _, ok := a["cpu_limit_percent"]; !ok {
		t.Errorf("limits missing: %v", a)
	}
	if other := list(f.req(f.admin, "GET", "/api/v1/usage/live", nil, reseller, nil)); len(other) != 0 {
		t.Errorf("a reseller sees accounts that are not theirs: %v", other)
	}
}
