package api

import (
	"context"
	"fmt"
	"net/http"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/mailspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

// mailInstallStatus asks the agent about an install started from the panel and switches e-mail on
// once it has finished.
func (s *Server) mailInstallStatus(ctx context.Context, p *principal) (proto.MailStatusResult, error) {
	var res proto.MailStatusResult
	if err := s.Agent.Call(ctx, proto.ActMailStatus, p.actor(), struct{}{}, &res); err != nil {
		return res, err
	}
	if res.State == "done" && !s.mailEnabled(ctx) {
		if err := s.Store.SetSetting(ctx, "mail.enabled", "1"); err != nil {
			return res, err
		}
	}
	return res, nil
}

func (rt *router) serverMail(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	st, err := rt.s.mailInstallStatus(r.Context(), p)
	if err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	writeJSON(w, 200, map[string]any{"installed": rt.s.mailEnabled(r.Context()), "supported": st.Supported,
		"state": st.State, "message": st.Message,
		"features": st.Features, "upgrade_state": st.UpgradeState, "upgrade_message": st.UpgradeMessage})
}

// serverMailInstall adds the mail server. Like the other installs of root-run software it asks
// for the password and is closed to API tokens and impersonated sessions.
func (rt *router) serverMailInstall(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		Host     string `json:"host"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if p.Session.ImpersonatorID != nil {
		writeProblem(w, 403, "impersonation", "Forbidden", "not allowed while impersonating", nil)
		return
	}
	if err := mailspec.ServerName(req.Host); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if ok, _ := auth.Verify(req.Password, p.User.PasswordHash); !ok {
		rt.s.auditLog(r, p, "mail.install", "server", req.Host, "denied", nil)
		writeProblem(w, 403, "invalid_credentials", "Invalid credentials", "your password is wrong", nil)
		return
	}
	if rt.s.mailEnabled(r.Context()) {
		writeProblem(w, 409, "conflict", "Conflict", "the mail server is already installed", nil)
		return
	}
	if _, err := rt.s.Store.GetDomainByName(r.Context(), req.Host); err == nil {
		rt.s.fail(w, r, fmt.Errorf("%w: %s is a hosted domain; the mail server needs a name of its own, such as mail.%s", validate.ErrInvalid, req.Host, req.Host), false)
		return
	}
	if err := rt.s.Agent.Call(r.Context(), proto.ActMailInstall, p.actor(), proto.MailInstallArgs{Host: req.Host}, nil); err != nil {
		rt.s.auditLog(r, p, "mail.install", "server", req.Host, "error", map[string]any{"error": err.Error()})
		rt.s.fail(w, r, err, true)
		return
	}
	rt.s.auditLog(r, p, "mail.install", "server", req.Host, "success", nil)
	writeJSON(w, 202, map[string]string{"status": "queued"})
}
