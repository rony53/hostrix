package api

import (
	"fmt"
	"net/http"
	"slices"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/fwspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

// guardCall runs one guard action and answers with the state of all guards.
func (rt *router) guardCall(w http.ResponseWriter, r *http.Request, p *principal, action, audit, target string, args any) {
	var st proto.GuardStatus
	if err := rt.s.Agent.Call(r.Context(), action, p.actor(), args, &st); err != nil {
		if audit != "" {
			rt.s.auditLog(r, p, audit, "server", target, "error", map[string]any{"error": err.Error()})
		}
		rt.s.fail(w, r, err, true)
		return
	}
	if audit != "" {
		rt.s.auditLog(r, p, audit, "server", target, "success", nil)
	}
	writeJSON(w, 200, st)
}

func (rt *router) guardsGet(w http.ResponseWriter, r *http.Request, p *principal) {
	if rt.can(w, r, p, auth.ServerManage, nil) {
		rt.guardCall(w, r, p, proto.ActGuardStatus, "", "", struct{}{})
	}
}

// guardInstall adds root-run software, so like the other installs it asks for the password.
func (rt *router) guardInstall(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		Tool         string `json:"tool"`
		Password     string `json:"password"`
		ShareSignals bool   `json:"share_signals"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if !slices.Contains([]string{proto.ToolFail2ban, proto.ToolCrowdSec, proto.ToolModSecurity}, req.Tool) {
		rt.s.fail(w, r, fmt.Errorf("%w: unknown tool", validate.ErrInvalid), false)
		return
	}
	if req.Tool == proto.ToolCrowdSec && !req.ShareSignals {
		rt.s.fail(w, r, fmt.Errorf("%w: CrowdSec sends the addresses that attack this server to crowdsec.net; agree to that to install it", validate.ErrInvalid), false)
		return
	}
	if ok, _ := auth.Verify(req.Password, p.User.PasswordHash); !ok {
		rt.s.auditLog(r, p, "guard.install", "server", req.Tool, "denied", nil)
		writeProblem(w, 403, "invalid_credentials", "Invalid credentials", "your password is wrong", nil)
		return
	}
	rt.guardCall(w, r, p, proto.ActGuardInstall, "guard.install", req.Tool, proto.GuardInstallArgs{Tool: req.Tool})
}

func (rt *router) guardPower(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		On bool `json:"on"`
	}
	tool := r.PathValue("tool")
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if tool != proto.ToolFail2ban && tool != proto.ToolCrowdSec {
		writeProblem(w, 404, "not_found", "Not found", "", nil)
		return
	}
	audit := "guard.off"
	if req.On {
		audit = "guard.on"
	}
	rt.guardCall(w, r, p, proto.ActGuardControl, audit, tool, proto.GuardControlArgs{Tool: tool, On: req.On})
}

func (rt *router) fail2banPut(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var s proto.Fail2banSettings
	err := readJSON(r, &s)
	if err == nil {
		err = fwspec.ValidateFail2ban(s)
	}
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.guardCall(w, r, p, proto.ActFail2banSet, "guard.settings", proto.ToolFail2ban, s)
}

func (rt *router) wafPut(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var s proto.WAFSettings
	err := readJSON(r, &s)
	if err == nil {
		err = fwspec.ValidateWAF(s)
	}
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.guardCall(w, r, p, proto.ActWAFSet, "guard.settings", proto.ToolModSecurity+" "+s.Mode, s)
}
