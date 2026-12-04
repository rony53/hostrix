package api

import (
	"net/http"

	"github.com/hostrix/hostrix/internal/store"
)

type liveUsage struct {
	AccountID       int64   `json:"account_id"`
	Username        string  `json:"username"`
	CPUPercent      float64 `json:"cpu_percent"`       // 100 = one core
	CPULimitPercent int64   `json:"cpu_limit_percent"` // 0 = unlimited
	MemoryBytes     uint64  `json:"memory_bytes"`
	MemoryLimitMB   int64   `json:"memory_limit_mb"` // 0 = unlimited
	Processes       int     `json:"processes"`
	ProcessLimit    int64   `json:"process_limit"` // 0 = unlimited
}

// usageLive reports the CPU, memory and processes of every hosting account the caller may see, as
// of the last sample.
func (rt *router) usageLive(w http.ResponseWriter, r *http.Request, p *principal) {
	if rt.s.Sampler == nil {
		writeProblem(w, 503, "unavailable", "Statistics unavailable", "", nil)
		return
	}
	users, err := rt.s.Store.ListUsers(r.Context(), p.User, 500, 0)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	packages := map[int64]*store.Package{}
	out := []liveUsage{}
	for _, u := range users {
		if !isHosting(u) {
			continue
		}
		now := rt.s.Sampler.User(int(*u.UID))
		l := liveUsage{AccountID: u.ID, Username: u.Username, CPUPercent: now.CPUPercent, MemoryBytes: now.MemoryBytes, Processes: now.Processes}
		if u.PackageID != nil {
			pkg, ok := packages[*u.PackageID]
			if !ok {
				if pkg, err = rt.s.Store.GetPackage(r.Context(), *u.PackageID); err != nil {
					rt.s.fail(w, r, err, false)
					return
				}
				packages[*u.PackageID] = pkg
			}
			l.CPULimitPercent, l.MemoryLimitMB, l.ProcessLimit = int64(pkg.CPUPercent), int64(pkg.MemoryMB), int64(pkg.MaxProcesses)
		}
		out = append(out, l)
	}
	writeJSON(w, 200, map[string]any{"sampled_at": rt.s.Sampler.Latest().SampledAt, "accounts": out})
}
