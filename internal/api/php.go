package api

import (
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

// settingPHPDefault is the version new domains get. Empty: whatever the agent calls the default.
const settingPHPDefault = "php.default"

// resetPHP forgets the cached list, so a version that was just installed shows up.
func (s *Server) resetPHP() {
	s.php.mu.Lock()
	defer s.php.mu.Unlock()
	s.php.at = time.Time{}
}

func (rt *router) serverPHP(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var cat proto.PHPCatalogResult
	if err := rt.s.Agent.Call(r.Context(), proto.ActPHPCatalog, p.actor(), struct{}{}, &cat); err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	rt.s.resetPHP()
	versions, err := rt.s.phpVersions(r.Context(), p)
	if err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	writeJSON(w, 200, map[string]any{"supported": cat.Supported, "repo_added": cat.RepoAdded, "items": cat.Items,
		"installed": versions.Versions, "default": versions.Default})
}

// serverPHPInstall adds a PHP version. It installs root-run software, possibly from a repository
// the server did not trust before, so it asks for the password and is closed to API tokens and
// impersonated sessions.
func (rt *router) serverPHPInstall(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		Version          string `json:"version"`
		Password         string `json:"password"`
		AcceptRepository bool   `json:"accept_repository"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if p.Session.ImpersonatorID != nil {
		writeProblem(w, 403, "impersonation", "Forbidden", "not allowed while impersonating", nil)
		return
	}
	if !slices.Contains(proto.InstallablePHP, req.Version) {
		rt.s.fail(w, r, fmt.Errorf("%w: this PHP version cannot be installed from the panel", validate.ErrInvalid), false)
		return
	}
	if ok, _ := auth.Verify(req.Password, p.User.PasswordHash); !ok {
		rt.s.auditLog(r, p, "php.install", "server", req.Version, "denied", nil)
		writeProblem(w, 403, "invalid_credentials", "Invalid credentials", "your password is wrong", nil)
		return
	}
	var cat proto.PHPCatalogResult
	if err := rt.s.Agent.Call(r.Context(), proto.ActPHPCatalog, p.actor(), struct{}{}, &cat); err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	if !cat.RepoAdded && !req.AcceptRepository {
		rt.s.fail(w, r, fmt.Errorf("%w: confirm adding the third-party repository ppa:ondrej/php", validate.ErrInvalid), false)
		return
	}
	// keep the default where it is: the agent would otherwise move it to a newer version
	if rt.s.Store.GetSetting(r.Context(), settingPHPDefault, "") == "" {
		versions, err := rt.s.phpVersions(r.Context(), p)
		if err != nil {
			rt.s.fail(w, r, err, true)
			return
		}
		if err := rt.s.Store.SetSetting(r.Context(), settingPHPDefault, versions.Default); err != nil {
			rt.s.fail(w, r, err, true)
			return
		}
	}
	if err := rt.s.Agent.Call(r.Context(), proto.ActPHPInstall, p.actor(), proto.PHPInstallArgs{Version: req.Version}, nil); err != nil {
		rt.s.auditLog(r, p, "php.install", "server", req.Version, "error", map[string]any{"error": err.Error()})
		rt.s.fail(w, r, err, true)
		return
	}
	rt.s.resetPHP()
	rt.s.auditLog(r, p, "php.install", "server", req.Version, "success", map[string]any{"repository_accepted": req.AcceptRepository})
	writeJSON(w, 202, map[string]string{"status": "queued"})
}

func (rt *router) serverPHPDefault(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		Version string `json:"version"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.s.resetPHP()
	versions, err := rt.s.phpVersions(r.Context(), p)
	if err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	if !slices.Contains(versions.Versions, req.Version) {
		rt.s.fail(w, r, fmt.Errorf("%w: that PHP version is not installed", validate.ErrInvalid), false)
		return
	}
	if err := rt.s.Store.SetSetting(r.Context(), settingPHPDefault, req.Version); err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	rt.s.auditLog(r, p, "php.default", "server", req.Version, "success", nil)
	writeJSON(w, 200, map[string]string{"default": req.Version})
}
