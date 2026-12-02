package api

import (
	"net/http"
	"time"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/proto"
)

func (rt *router) updateCheck(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(150 * time.Second))
	var res proto.UpdateCheckResult
	if err := rt.s.Agent.Call(r.Context(), proto.ActUpdateCheck, p.actor(), proto.UpdateCheckArgs{}, &res); err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	writeJSON(w, 200, res)
}

// updateApply installs the signed release the administrator just saw. Because it replaces the
// code that runs as root, it asks for the password again and is closed to API tokens and
// impersonated sessions.
func (rt *router) updateApply(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		Version  string `json:"version"`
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
	if ok, _ := auth.Verify(req.Password, p.User.PasswordHash); !ok {
		rt.s.auditLog(r, p, "panel.update", "server", req.Version, "denied", nil)
		writeProblem(w, 403, "invalid_credentials", "Invalid credentials", "your password is wrong", nil)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(150 * time.Second))
	if err := rt.s.Agent.Call(r.Context(), proto.ActUpdateApply, p.actor(), proto.UpdateApplyArgs{Version: req.Version}, nil); err != nil {
		rt.s.auditLog(r, p, "panel.update", "server", req.Version, "error", map[string]any{"error": err.Error()})
		rt.s.fail(w, r, err, true)
		return
	}
	rt.s.auditLog(r, p, "panel.update", "server", req.Version, "success", nil)
	writeJSON(w, 202, map[string]string{"status": "started"})
}
