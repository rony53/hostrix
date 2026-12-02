package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"

	"github.com/hostrix/hostrix/internal/appspec"
	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

// environment values may be secrets: encrypted at rest, bound to the account and variable name
func appEnvAAD(userID int64, key string) []byte { return []byte("apps.env:" + idStr(userID) + ":" + key) }

func (s *Server) sealEnv(userID int64, env map[string]string) (map[string][]byte, error) {
	out := map[string][]byte{}
	for k, v := range env {
		b, err := s.Key.Seal([]byte(v), appEnvAAD(userID, k))
		if err != nil {
			return nil, err
		}
		out[k] = b
	}
	return out, nil
}

func (s *Server) openEnv(ctx context.Context, a *store.App) (map[string]string, error) {
	enc, err := s.Store.AppEnv(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, v := range enc {
		b, err := s.Key.Open(v, appEnvAAD(a.UserID, k))
		if err != nil {
			return nil, fmt.Errorf("cannot decrypt environment variable %s: %w", k, err)
		}
		out[k] = string(b)
	}
	return out, nil
}

// syncApps publishes the applications of an account that should be running.
func (s *Server) syncApps(ctx context.Context, p *principal, o *store.User) error {
	apps, err := s.Store.ListApps(ctx, o.ID)
	if err != nil {
		return err
	}
	args := proto.AppSyncArgs{Owner: owner(o), Apps: []proto.AppUnit{}}
	if o.Status == "active" {
		for _, a := range apps {
			if a.Status != "running" {
				continue
			}
			env, err := s.openEnv(ctx, a)
			if err != nil {
				return err
			}
			args.Apps = append(args.Apps, proto.AppUnit{ID: a.ID, Dir: a.Dir, Entry: a.Entry, Port: a.Port, Env: env})
		}
	}
	return s.Agent.Call(ctx, proto.ActAppSync, p.actor(), args, nil)
}

// proxyPort is the port a domain's web server should forward to (0 = serve files as usual).
func (s *Server) proxyPort(ctx context.Context, domainID int64) int {
	a, err := s.Store.AppForDomain(ctx, domainID)
	if err != nil || a.Status != "running" {
		return 0
	}
	return a.Port
}

// publishApp applies the process state and then every domain whose routing may have changed.
func (s *Server) publishApp(ctx context.Context, p *principal, o *store.User, domainIDs ...*int64) error {
	if err := s.syncApps(ctx, p, o); err != nil {
		return err
	}
	done := map[int64]bool{}
	for _, id := range domainIDs {
		if id == nil || done[*id] {
			continue
		}
		done[*id] = true
		d, err := s.Store.GetDomain(ctx, *id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if err := s.syncDomain(ctx, p, d, o, specOpts{}); err != nil {
			return err
		}
	}
	return nil
}

type appReq struct {
	Name     string             `json:"name"`
	Dir      *string            `json:"app_root"`
	Entry    *string            `json:"startup_file"`
	DomainID *int64             `json:"domain_id"` // 0 = not connected
	Env      *map[string]string `json:"env"`
}

// apply validates the request against the account and copies it into a.
func (s *Server) applyAppReq(ctx context.Context, q appReq, a *store.App) error {
	var err error
	if q.Dir != nil {
		if a.Dir, err = appspec.Dir(*q.Dir); err != nil {
			return err
		}
	}
	if q.Entry != nil {
		if a.Entry, err = appspec.Entry(*q.Entry); err != nil {
			return err
		}
	}
	if q.DomainID != nil {
		if *q.DomainID == 0 {
			a.DomainID = nil
		} else {
			d, err := s.Store.GetDomain(ctx, *q.DomainID)
			if err != nil || d.UserID != a.UserID || d.Type == "alias" {
				return fmt.Errorf("%w: unknown domain", validate.ErrInvalid)
			}
			if other, err := s.Store.AppForDomain(ctx, d.ID); err == nil && other.ID != a.ID {
				return fmt.Errorf("%w: %s is already used by the application %q", validate.ErrInvalid, d.Name, other.Name)
			}
			a.DomainID = &d.ID
		}
	}
	a.EnvEnc = nil
	if q.Env != nil {
		if err := appspec.Env(*q.Env); err != nil {
			return err
		}
		if a.EnvEnc, err = s.sealEnv(a.UserID, *q.Env); err != nil {
			return err
		}
	}
	return nil
}

func (rt *router) appList(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	apps, err := s.Store.ListApps(ctx, o.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	type view struct {
		*store.App
		State   string   `json:"state"`
		EnvKeys []string `json:"env_keys"` // names only: values are never sent back
	}
	out := []view{}
	for _, a := range apps {
		v := view{App: a, State: "stopped", EnvKeys: []string{}}
		if a.Status == "running" {
			var res proto.AppResult
			v.State = "unknown"
			if err := s.Agent.Call(ctx, proto.ActAppControl, p.actor(), proto.AppControlArgs{Owner: owner(o), ID: a.ID, Op: "status"}, &res); err == nil && res.State != "" {
				v.State = res.State
			}
		}
		if enc, err := s.Store.AppEnv(ctx, a.ID); err == nil {
			for k := range enc {
				v.EnvKeys = append(v.EnvKeys, k)
			}
			sort.Strings(v.EnvKeys)
		}
		out = append(out, v)
	}
	var limit int64
	if o.PackageID != nil {
		if pkg, err := s.Store.GetPackage(ctx, *o.PackageID); err == nil {
			limit = pkg.MaxApps
		}
	}
	writeJSON(w, 200, map[string]any{"apps": out, "max_apps": limit})
}

func (rt *router) appCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	o := rt.fsTarget(w, r, p)
	if o == nil {
		return
	}
	var req appReq
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	a := store.App{UserID: o.ID, Name: req.Name}
	if err := appspec.Name(a.Name); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if req.Dir == nil || req.Entry == nil {
		s.fail(w, r, fmt.Errorf("%w: app_root and startup_file are required", validate.ErrInvalid), false)
		return
	}
	if err := s.applyAppReq(ctx, req, &a); err != nil {
		s.fail(w, r, err, false)
		return
	}
	existing, err := s.Store.ListApps(ctx, o.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	limit := int64(20)
	if o.PackageID != nil {
		if pkg, err := s.Store.GetPackage(ctx, *o.PackageID); err == nil && pkg.MaxApps > 0 {
			limit = pkg.MaxApps
		}
	}
	if int64(len(existing)) >= limit {
		writeProblem(w, 403, "quota_exceeded", "Quota exceeded", fmt.Sprintf("your package allows %d applications", limit), nil)
		return
	}
	if _, err := s.fs(ctx, p, o, proto.FSRequest{Op: "mkdir", Path: a.Dir, Overwrite: true}); err != nil { // Overwrite = parents
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	id, err := s.Store.CreateApp(ctx, a, appspec.MinPort, appspec.MaxPort)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	created, err := s.Store.GetApp(ctx, id)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "app.create", "app", idStr(id), "success", map[string]any{"name": a.Name})
	writeJSON(w, 201, map[string]any{"app": created})
}

func (rt *router) loadApp(w http.ResponseWriter, r *http.Request, p *principal) (*store.App, *store.User) {
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	a, err := rt.s.Store.GetApp(r.Context(), id)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	o, err := rt.s.Store.GetUser(r.Context(), a.UserID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	if !rt.can(w, r, p, auth.AccountView, o) {
		return nil, nil
	}
	if o.Status != "active" && p.User.Role == "user" {
		writeProblem(w, 403, "account_suspended", "Account suspended", "", nil)
		return nil, nil
	}
	return a, o
}

// checkEntry refuses to run an application whose startup file is not there: node would only crash
// repeatedly, with the reason hidden in the logs.
func (s *Server) checkEntry(ctx context.Context, p *principal, o *store.User, a *store.App) error {
	file := a.Dir + "/" + a.Entry
	_, err := s.fs(ctx, p, o, proto.FSRequest{Op: "stat", Path: file})
	var pe *proto.Error
	if errors.As(err, &pe) && pe.Code == proto.CodeNotFound {
		return fmt.Errorf("%w: there is no file ~/%s. The application folder starts inside your home folder (for example apps/%s or domains/example.com/public_html); upload the code there or edit the application", validate.ErrInvalid, file, a.Name)
	}
	return err
}

// changeApp saves next and publishes it; if publishing fails the previous state is restored.
func (rt *router) changeApp(w http.ResponseWriter, r *http.Request, p *principal, o *store.User, prev, next store.App, action string) {
	s := rt.s
	ctx := r.Context()
	if next.Status == "running" {
		if err := s.checkEntry(ctx, p, o, &next); err != nil {
			s.fail(w, r, err, p.User.Role == "admin")
			return
		}
	}
	prevEnv, err := s.Store.AppEnv(ctx, prev.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.Store.SaveApp(ctx, next); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.publishApp(ctx, p, o, prev.DomainID, next.DomainID); err != nil {
		if next.EnvEnc != nil {
			prev.EnvEnc = prevEnv
		}
		_ = s.Store.SaveApp(ctx, prev)
		_ = s.publishApp(ctx, p, o, prev.DomainID, next.DomainID)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, action, "app", idStr(next.ID), "success", nil)
	writeJSON(w, 200, map[string]any{"app": next})
}

func (rt *router) appUpdate(w http.ResponseWriter, r *http.Request, p *principal) {
	a, o := rt.loadApp(w, r, p)
	if a == nil {
		return
	}
	var req appReq
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	next := *a
	if err := rt.s.applyAppReq(r.Context(), req, &next); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.changeApp(w, r, p, o, *a, next, "app.update")
}

func (rt *router) appAction(op string) authedFn {
	return func(w http.ResponseWriter, r *http.Request, p *principal) {
		s := rt.s
		a, o := rt.loadApp(w, r, p)
		if a == nil {
			return
		}
		switch op {
		case "start", "stop":
			if op == "start" && o.Status != "active" {
				s.fail(w, r, fmt.Errorf("%w: the account is suspended", validate.ErrInvalid), false)
				return
			}
			next := *a
			next.Status = map[string]string{"start": "running", "stop": "stopped"}[op]
			rt.changeApp(w, r, p, o, *a, next, "app."+op)
		case "restart", "logs", "install":
			if op == "restart" && a.Status != "running" {
				s.fail(w, r, fmt.Errorf("%w: the application is stopped", validate.ErrInvalid), false)
				return
			}
			ctx, cancel := longRequest(w, r)
			defer cancel()
			if op == "restart" {
				if err := s.checkEntry(ctx, p, o, a); err != nil {
					s.fail(w, r, err, p.User.Role == "admin")
					return
				}
			}
			var res proto.AppResult
			if err := s.Agent.Call(ctx, proto.ActAppControl, p.actor(), proto.AppControlArgs{Owner: owner(o), ID: a.ID, Op: op, Dir: a.Dir}, &res); err != nil {
				s.fail(w, r, err, p.User.Role == "admin")
				return
			}
			if op != "logs" {
				s.auditLog(r, p, "app."+op, "app", idStr(a.ID), "success", nil)
			}
			writeJSON(w, 200, map[string]any{"output": res.Output})
		}
	}
}

func (rt *router) appDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	a, o := rt.loadApp(w, r, p)
	if a == nil {
		return
	}
	// stop and detach before publishing, so the domain goes back to serving files
	detached := *a
	detached.Status, detached.DomainID, detached.EnvEnc = "stopped", nil, nil
	if err := s.Store.SaveApp(ctx, detached); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.publishApp(ctx, p, o, a.DomainID); err != nil {
		restore := *a
		restore.EnvEnc = nil
		_ = s.Store.SaveApp(ctx, restore)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	if err := s.Store.DeleteApp(ctx, a.ID); err != nil {
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "app.delete", "app", idStr(a.ID), "success", map[string]any{"name": a.Name})
	w.WriteHeader(http.StatusNoContent) // the application's files stay in the home
}
