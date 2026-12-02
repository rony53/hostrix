package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/cronspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
)

// syncCron publishes an account's complete set of active jobs; a suspended account has none.
func (s *Server) syncCron(ctx context.Context, p *principal, o *store.User) error {
	jobs, err := s.Store.ListCron(ctx, o.ID)
	if err != nil {
		return err
	}
	args := proto.CronSyncArgs{Owner: owner(o), Jobs: []proto.CronJob{}}
	if o.Status == "active" {
		for _, j := range jobs {
			if j.Enabled {
				args.Jobs = append(args.Jobs, proto.CronJob{ID: j.ID, Schedule: j.Schedule, Command: j.Command})
			}
		}
	}
	return s.Agent.Call(ctx, proto.ActCronSync, p.actor(), args, nil)
}

type cronReq struct {
	Schedule string `json:"schedule"`
	Command  string `json:"command"`
	Enabled  *bool  `json:"enabled"`
}

func (q cronReq) apply(j *store.CronJob) error {
	j.Schedule = strings.Join(strings.Fields(q.Schedule), " ")
	if _, err := cronspec.OnCalendar(j.Schedule); err != nil {
		return err
	}
	command, err := cronspec.Command(q.Command)
	if err != nil {
		return err
	}
	j.Command = command
	if q.Enabled != nil {
		j.Enabled = *q.Enabled
	}
	return nil
}

func (rt *router) cronList(w http.ResponseWriter, r *http.Request, p *principal) {
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	jobs, err := rt.s.Store.ListCron(r.Context(), o.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if jobs == nil {
		jobs = []*store.CronJob{}
	}
	var limit int64
	if o.PackageID != nil {
		if pkg, err := rt.s.Store.GetPackage(r.Context(), *o.PackageID); err == nil {
			limit = pkg.MaxCron
		}
	}
	writeJSON(w, 200, map[string]any{"jobs": jobs, "max_jobs": limit})
}

func (rt *router) cronCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	var req cronReq
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	j := store.CronJob{UserID: o.ID, Enabled: true}
	if err := req.apply(&j); err != nil {
		s.fail(w, r, err, false)
		return
	}
	existing, err := s.Store.ListCron(ctx, o.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	limit := int64(100)
	if o.PackageID != nil {
		if pkg, err := s.Store.GetPackage(ctx, *o.PackageID); err == nil && pkg.MaxCron > 0 {
			limit = pkg.MaxCron
		}
	}
	if int64(len(existing)) >= limit {
		writeProblem(w, 403, "quota_exceeded", "Quota exceeded", fmt.Sprintf("your package allows %d scheduled jobs", limit), nil)
		return
	}
	if j.ID, err = s.Store.SaveCron(ctx, j); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncCron(ctx, p, o); err != nil {
		_ = s.Store.DeleteCron(ctx, j.ID)
		_ = s.syncCron(ctx, p, o)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "cron.create", "cron_job", idStr(j.ID), "success", map[string]any{"schedule": j.Schedule})
	writeJSON(w, 201, map[string]any{"job": j})
}

func (rt *router) loadCron(w http.ResponseWriter, r *http.Request, p *principal) (*store.CronJob, *store.User) {
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	j, err := rt.s.Store.GetCron(r.Context(), id)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	o, err := rt.s.Store.GetUser(r.Context(), j.UserID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	if !rt.can(w, r, p, auth.AccountView, o) {
		return nil, nil
	}
	return j, o
}

func (rt *router) cronUpdate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	j, o := rt.loadCron(w, r, p)
	if j == nil {
		return
	}
	req := cronReq{Schedule: j.Schedule, Command: j.Command}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	prev := *j
	if err := req.apply(j); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if _, err := s.Store.SaveCron(ctx, *j); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncCron(ctx, p, o); err != nil {
		_, _ = s.Store.SaveCron(ctx, prev)
		_ = s.syncCron(ctx, p, o)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "cron.update", "cron_job", idStr(j.ID), "success", nil)
	writeJSON(w, 200, map[string]any{"job": j})
}

func (rt *router) cronDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	j, o := rt.loadCron(w, r, p)
	if j == nil {
		return
	}
	if err := s.Store.DeleteCron(ctx, j.ID); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncCron(ctx, p, o); err != nil {
		restored := *j
		restored.ID = 0
		_, _ = s.Store.SaveCron(ctx, restored)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "cron.delete", "cron_job", idStr(j.ID), "success", nil)
	w.WriteHeader(http.StatusNoContent)
}
