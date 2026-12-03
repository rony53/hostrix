package api

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
)

const (
	usageInterval    = time.Hour
	usageMinInterval = time.Minute // a customer cannot make the server walk their files more often
	maxUsageRounds   = 64          // pieces of a very long log counted in one run; the rest next time
)

type diskReport struct {
	FilesBytes     int64   `json:"files_bytes"` // everything in the home directory
	MailBytes      int64   `json:"mail_bytes"`  // part of files_bytes
	DatabasesBytes int64   `json:"databases_bytes"`
	TotalBytes     int64   `json:"total_bytes"`
	Inodes         int64   `json:"inodes"`
	LimitMB        int64   `json:"limit_mb"` // 0 = unlimited
	MeasuredAt     *string `json:"measured_at"`
}

type bandwidthReport struct {
	Month   string           `json:"month"`
	Bytes   int64            `json:"bytes"`
	LimitMB int64            `json:"limit_mb"` // 0 = unlimited
	Days    []store.DayBytes `json:"days,omitempty"`
}

type usageReport struct {
	AccountID int64           `json:"account_id"`
	Username  string          `json:"username"`
	Status    string          `json:"status"`
	Disk      diskReport      `json:"disk"`
	Bandwidth bandwidthReport `json:"bandwidth"`
}

func isHosting(u *store.User) bool {
	return u.Role == "user" && u.UID != nil && u.LinuxUser != nil
}

func (s *Server) usageReport(ctx context.Context, u *store.User, month string, days bool) (*usageReport, error) {
	d, err := s.Store.LatestDiskUsage(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	traffic, err := s.Store.Traffic(ctx, u.ID, month)
	if err != nil {
		return nil, err
	}
	out := &usageReport{AccountID: u.ID, Username: u.Username, Status: u.Status,
		Disk:      diskReport{FilesBytes: d.FilesBytes, MailBytes: d.MailBytes, DatabasesBytes: d.DBBytes, TotalBytes: d.FilesBytes + d.DBBytes, Inodes: d.Inodes},
		Bandwidth: bandwidthReport{Month: month}}
	if d.MeasuredAt != "" {
		out.Disk.MeasuredAt = &d.MeasuredAt
	}
	for _, t := range traffic {
		out.Bandwidth.Bytes += t.Bytes
	}
	if days {
		out.Bandwidth.Days = traffic
	}
	if u.PackageID != nil {
		if pkg, err := s.Store.GetPackage(ctx, *u.PackageID); err == nil {
			out.Disk.LimitMB, out.Bandwidth.LimitMB = pkg.DiskMB, pkg.BandwidthMB
		}
	}
	return out, nil
}

// measureUsage reads the account's disk use and the new traffic of its domains. One run per
// account at a time: two would count the same log lines twice. With minAge, nothing is done if the
// last measurement is younger.
func (s *Server) measureUsage(ctx context.Context, actor proto.Actor, u *store.User, minAge time.Duration) error {
	lock, _ := s.usageLocks.LoadOrStore(u.ID, &sync.Mutex{})
	mu := lock.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()
	if minAge > 0 { // checked under the lock, so waiting requests see the run before them
		last, err := s.Store.LatestDiskUsage(ctx, u.ID)
		if err != nil || time.Since(store.ParseTime(last.MeasuredAt)) < minAge {
			return err
		}
	}

	domains, err := s.Store.ListDomains(ctx, u.ID)
	if err != nil {
		return err
	}
	var cursors []proto.UsageCursor
	for _, d := range domains {
		head, offset, err := s.Store.LogCursor(ctx, d.Name)
		if err != nil {
			return err
		}
		cursors = append(cursors, proto.UsageCursor{Domain: d.Name, Head: head, Offset: offset})
	}
	var disk *proto.UsageDisk
	for round := 0; round < maxUsageRounds && (round == 0 || len(cursors) > 0); round++ {
		var res proto.UsageResult
		if err := s.Agent.Call(ctx, proto.ActUsageCollect, actor,
			proto.UsageArgs{Username: u.Username, UID: *u.UID, Disk: round == 0, Logs: cursors}, &res); err != nil {
			return err
		}
		for _, w := range res.Warnings {
			s.Log.Warn("usage", "account", u.Username, "warning", w)
		}
		if round == 0 {
			disk = res.Disk
		}
		var counted []store.LogCount
		cursors = nil
		for _, l := range res.Logs {
			counted = append(counted, store.LogCount{Domain: l.Domain, Head: l.Head, Offset: l.Offset, Days: l.Days})
			if l.More {
				cursors = append(cursors, l.UsageCursor)
			}
		}
		if err := s.Store.SaveTraffic(ctx, u.ID, counted); err != nil {
			return err
		}
	}
	if disk == nil {
		return nil
	}
	dbBytes, err := s.databaseBytes(ctx, actor, u)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	return s.Store.SaveDiskUsage(ctx, u.ID, now.Format("2006-01-02"), store.DiskUsage{FilesBytes: disk.FilesBytes,
		MailBytes: disk.MailBytes, DBBytes: dbBytes, Inodes: disk.Inodes, MeasuredAt: store.Format(now)})
}

func (s *Server) databaseBytes(ctx context.Context, actor proto.Actor, u *store.User) (int64, error) {
	dbs, err := s.Store.ListDatabases(ctx, u.ID)
	if err != nil || len(dbs) == 0 {
		return 0, err
	}
	names := make([]string, len(dbs))
	for i, d := range dbs {
		names[i] = d.Name
	}
	var st proto.DBStatsResult
	if err := s.Agent.Call(ctx, proto.ActDBStats, actor, proto.DBStatsArgs{Owner: owner(u), Names: names}, &st); err != nil {
		return 0, err
	}
	s.Store.SetDatabaseSizes(ctx, st.Sizes)
	var total int64
	for _, n := range st.Sizes {
		total += n
	}
	return total, nil
}

// collectUsage measures every hosting account once.
func (s *Server) collectUsage(ctx context.Context) {
	system := &store.User{Role: "admin", Status: "active"}
	actor := (&principal{User: system}).actor()
	for offset := 0; ctx.Err() == nil; offset += 500 {
		users, err := s.Store.ListUsers(ctx, system, 500, offset)
		if err != nil {
			s.Log.Warn("usage: listing accounts failed", "err", err)
			return
		}
		for _, u := range users {
			if !isHosting(u) || u.Status == "pending_delete" || ctx.Err() != nil {
				continue
			}
			if err := s.measureUsage(ctx, actor, u, 0); err != nil {
				s.Log.Warn("usage: measuring failed", "account", u.Username, "err", err)
			}
		}
		if len(users) < 500 {
			return
		}
	}
}

// RunUsage collects disk and bandwidth use shortly after the start and then every hour.
func (s *Server) RunUsage(ctx context.Context) {
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.collectUsage(ctx)
			t.Reset(usageInterval)
		}
	}
}

// ---- handlers ----

func usageMonth(w http.ResponseWriter, r *http.Request) (string, bool) {
	m := r.URL.Query().Get("month")
	if m == "" {
		return time.Now().UTC().Format("2006-01"), true
	}
	if _, err := time.Parse("2006-01", m); err != nil {
		writeProblem(w, 422, "validation", "Validation failed", "month must look like 2026-12", nil)
		return "", false
	}
	return m, true
}

// usageList reports every hosting account the caller may see.
func (rt *router) usageList(w http.ResponseWriter, r *http.Request, p *principal) {
	month, ok := usageMonth(w, r)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	users, err := rt.s.Store.ListUsers(r.Context(), p.User, limit, max(offset, 0))
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	out := []*usageReport{}
	for _, u := range users {
		if !isHosting(u) {
			continue
		}
		rep, err := rt.s.usageReport(r.Context(), u, month, false)
		if err != nil {
			rt.s.fail(w, r, err, false)
			return
		}
		out = append(out, rep)
	}
	writeJSON(w, 200, map[string]any{"month": month, "accounts": out})
}

func (rt *router) usageTarget(w http.ResponseWriter, r *http.Request, p *principal) *store.User {
	t := rt.loadTarget(w, r, p, auth.AccountView)
	if t != nil && !isHosting(t) {
		writeProblem(w, 422, "validation", "Validation failed", "this account has no hosting (web) service", nil)
		return nil
	}
	return t
}

func (rt *router) writeUsage(w http.ResponseWriter, r *http.Request, u *store.User, month string) {
	rep, err := rt.s.usageReport(r.Context(), u, month, true)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	writeJSON(w, 200, map[string]any{"usage": rep})
}

func (rt *router) usageGet(w http.ResponseWriter, r *http.Request, p *principal) {
	t := rt.usageTarget(w, r, p)
	if t == nil {
		return
	}
	if month, ok := usageMonth(w, r); ok {
		rt.writeUsage(w, r, t, month)
	}
}

// usageRefresh measures the account now.
func (rt *router) usageRefresh(w http.ResponseWriter, r *http.Request, p *principal) {
	t := rt.usageTarget(w, r, p)
	if t == nil {
		return
	}
	month, ok := usageMonth(w, r)
	if !ok {
		return
	}
	var minAge time.Duration
	if p.User.Role == "user" {
		minAge = usageMinInterval
	}
	ctx, cancel := longRequest(w, r)
	defer cancel()
	if err := rt.s.measureUsage(ctx, p.actor(), t, minAge); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	rt.writeUsage(w, r, t, month)
}
