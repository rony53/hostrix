package api

import (
	"context"
	"fmt"
	"net/http"

	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

// The web firewall per website. Whoever manages a domain decides whether it is checked; whether
// the server records or blocks stays with the administrator (Server Protection).

type wafDomain struct {
	ID      int64    `json:"id"`
	Name    string   `json:"name"`
	Aliases []string `json:"aliases"` // follow the domain's setting
	Enabled bool     `json:"enabled"`
}

func (s *Server) wafState(ctx context.Context, p *principal) (proto.WAFState, error) {
	var st proto.WAFState
	err := s.Agent.Call(ctx, proto.ActWAFState, p.actor(), struct{}{}, &st)
	return st, err
}

func (rt *router) wafList(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	st, err := s.wafState(r.Context(), p)
	if err != nil {
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	ds, err := s.Store.ListDomains(r.Context(), o.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	out := []wafDomain{}
	for _, d := range ds {
		if d.Type != "alias" {
			out = append(out, wafDomain{ID: d.ID, Name: d.Name, Aliases: s.viewOf(r.Context(), d).Aliases, Enabled: d.WAFEnabled})
		}
	}
	writeJSON(w, 200, map[string]any{"installed": st.Installed, "mode": st.Mode, "domains": out})
}

func (rt *router) wafDomainPut(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	switch {
	case req.Enabled == nil:
		s.fail(w, r, fmt.Errorf("%w: enabled is required", validate.ErrInvalid), false)
		return
	case d.Type == "alias":
		s.fail(w, r, fmt.Errorf("%w: alias domains share the settings of their target", validate.ErrInvalid), false)
		return
	}
	st, err := s.wafState(ctx, p)
	if err != nil {
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	if !st.Installed && !*req.Enabled {
		writeProblem(w, 409, "conflict", "Conflict", "the web firewall is not installed on this server", nil)
		return
	}
	old := *d
	d.WAFEnabled = *req.Enabled
	if err := s.Store.SaveDomain(ctx, d); err != nil {
		s.fail(w, r, err, false)
		return
	}
	detail := map[string]any{"enabled": d.WAFEnabled}
	if err := s.syncDomain(ctx, p, d, o, specOpts{}); err != nil {
		_ = s.Store.SaveDomain(ctx, &old)
		s.auditLog(r, p, "domain.waf", "domain", d.Name, "error", map[string]any{"enabled": !old.WAFEnabled, "error": err.Error()})
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "domain.waf", "domain", d.Name, "success", detail)
	writeJSON(w, 200, map[string]any{"enabled": d.WAFEnabled})
}
