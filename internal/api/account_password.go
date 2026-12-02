package api

import (
	"net/http"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/validate"
)

// accountPassword lets an administrator (or a reseller, for its own customers) set a new panel
// password for another account. The account is signed out everywhere. Nobody can use it on
// themselves: their own password needs the current one (POST /auth/password).
func (rt *router) accountPassword(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	t := rt.loadTarget(w, r, p, auth.AccountManage)
	if t == nil {
		return
	}
	if p.Session.ImpersonatorID != nil {
		writeProblem(w, 403, "impersonation", "Forbidden", "not allowed while impersonating", nil)
		return
	}
	var req struct {
		Password   string `json:"password"`
		Disable2FA bool   `json:"disable_2fa"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if req.Disable2FA && p.User.Role != "admin" {
		writeProblem(w, 403, "forbidden", "Forbidden", "only an administrator can switch off two-factor authentication", nil)
		return
	}
	if err := validate.Password(req.Password); err != nil {
		s.fail(w, r, err, false)
		return
	}
	hash, err := auth.Hash(req.Password, s.Hash)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.Store.SetPassword(ctx, t.ID, hash); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if req.Disable2FA {
		if err := s.Store.DisableTOTP(ctx, t.ID); err != nil {
			s.fail(w, r, err, false)
			return
		}
		if err := s.Store.ReplaceRecoveryCodes(ctx, t.ID, nil); err != nil {
			s.fail(w, r, err, false)
			return
		}
	}
	if err := s.Store.DeleteUserSessions(ctx, t.ID); err != nil {
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "account.password", "user", idStr(t.ID), "success", map[string]any{"disabled_2fa": req.Disable2FA})
	w.WriteHeader(http.StatusNoContent)
}
