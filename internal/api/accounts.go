package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

func limitsOf(p *store.Package) proto.Limits {
	return proto.Limits{DiskMB: p.DiskMB, Inodes: p.Inodes, CPUPercent: p.CPUPercent, MemoryMB: p.MemoryMB,
		MaxProcesses: p.MaxProcesses, IOWeight: p.IOWeight}
}

func idStr(id int64) string { return strconv.FormatInt(id, 10) }

func (rt *router) accountList(w http.ResponseWriter, r *http.Request, p *principal) {
	// Every role may list: the store scopes results to what the viewer may see.
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	us, err := rt.s.Store.ListUsers(r.Context(), p.User, limit, max(offset, 0))
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if us == nil {
		us = []*store.User{}
	}
	writeJSON(w, 200, map[string]any{"accounts": us})
}

// loadTarget fetches the account in the path and applies the policy; 404 hides foreign accounts.
func (rt *router) loadTarget(w http.ResponseWriter, r *http.Request, p *principal, act auth.Action) *store.User {
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil
	}
	t, err := rt.s.Store.GetUser(r.Context(), id)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil
	}
	if !rt.can(w, r, p, act, t) {
		return nil
	}
	return t
}

func (rt *router) accountGet(w http.ResponseWriter, r *http.Request, p *principal) {
	if t := rt.loadTarget(w, r, p, auth.AccountView); t != nil {
		writeJSON(w, 200, map[string]any{"account": t})
	}
}

type createAccountReq struct {
	Username  string `json:"username"`
	Email     string `json:"email"`
	Password  string `json:"password"`
	Role      string `json:"role"`
	PackageID *int64 `json:"package_id"`
	Domain    string `json:"domain"`    // required for role user: becomes the primary domain
	ParentID  *int64 `json:"parent_id"` // admin only: assign to a reseller
	// for role reseller: the limits the new reseller gets; left out or 0 = unlimited
	ResellerPackageID *int64 `json:"reseller_package_id"`
}

func (rt *router) accountCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	if !rt.can(w, r, p, auth.AccountCreate, nil) {
		return
	}
	var req createAccountReq
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if req.Role == "" {
		req.Role = "user"
	}
	for _, err := range []error{validate.Username(req.Username), validate.Email(req.Email), validate.Password(req.Password), validate.Role(req.Role)} {
		if err != nil {
			s.fail(w, r, err, false)
			return
		}
	}
	if !auth.CanCreateRole(p.User, req.Role) {
		s.auditLog(r, p, "account.create", "user", req.Username, "denied", map[string]any{"role": req.Role})
		writeProblem(w, 403, "forbidden", "Forbidden", "you may not create accounts with this role", nil)
		return
	}

	parent := p.User.ID
	if req.ParentID != nil {
		if p.User.Role != "admin" {
			writeProblem(w, 403, "forbidden", "Forbidden", "only administrators may set parent_id", nil)
			return
		}
		pu, err := s.Store.GetUser(ctx, *req.ParentID)
		if err != nil || (pu.Role != "reseller" && pu.Role != "admin") {
			s.fail(w, r, fmt.Errorf("%w: parent_id must be a reseller or admin", validate.ErrInvalid), false)
			return
		}
		parent = pu.ID
	}

	var resellerPkg *int64
	if req.ResellerPackageID != nil && *req.ResellerPackageID != 0 {
		if req.Role != "reseller" {
			s.fail(w, r, fmt.Errorf("%w: only resellers have reseller packages", validate.ErrInvalid), false)
			return
		}
		if _, err := s.Store.GetResellerPackage(ctx, *req.ResellerPackageID); err != nil {
			s.fail(w, r, fmt.Errorf("%w: unknown reseller_package_id", validate.ErrInvalid), false)
			return
		}
		resellerPkg = req.ResellerPackageID
	}

	hosting := req.Role == "user"
	var pkg *store.Package
	if hosting {
		if req.PackageID == nil {
			s.fail(w, r, fmt.Errorf("%w: package_id is required for hosting accounts", validate.ErrInvalid), false)
			return
		}
		var err error
		if pkg, err = rt.usablePackage(ctx, p.User, *req.PackageID); err != nil {
			s.fail(w, r, err, false)
			return
		}
	}
	// the domain is checked before anything is made
	var site *store.Domain
	switch {
	case hosting && req.Domain == "":
		s.fail(w, r, fmt.Errorf("%w: domain is required for hosting accounts", validate.ErrInvalid), false)
		return
	case !hosting && req.Domain != "":
		s.fail(w, r, fmt.Errorf("%w: only hosting accounts have a domain", validate.ErrInvalid), false)
		return
	case hosting:
		var err error
		if site, err = s.primaryDomain(ctx, p, req.Domain); errors.Is(err, store.ErrConflict) {
			writeProblem(w, 409, "domain_taken", "Conflict", "this domain is already in use on the server", nil)
			return
		} else if err != nil {
			s.fail(w, r, err, p.User.Role == "admin")
			return
		}
	}
	if err := rt.checkResellerQuota(ctx, parent, pkg); err != nil {
		s.auditLog(r, p, "account.create", "user", req.Username, "denied", map[string]any{"reason": "quota"})
		rt.failQuota(w, r, err)
		return
	}

	hash, err := auth.Hash(req.Password, s.Hash)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	nu := store.NewUser{Username: req.Username, Email: req.Email, PasswordHash: hash, Role: req.Role, ParentID: &parent,
		PackageID: req.PackageID, Hosting: hosting}
	u, err := s.Store.CreateUser(ctx, nu)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if req.Role == "reseller" {
		if err := s.Store.SetResellerPackage(ctx, u.ID, resellerPkg); err != nil {
			_ = s.Store.DeleteUser(ctx, u.ID)
			s.fail(w, r, err, false)
			return
		}
	}
	var warnings []string
	if hosting {
		var res proto.ActionResult
		err := s.Agent.Call(ctx, proto.ActAccountCreate, p.actor(), proto.AccountCreateArgs{
			Username: u.Username, UID: *u.UID, GID: *u.GID, Limits: limitsOf(pkg)}, &res)
		if err != nil {
			_ = s.Store.DeleteUser(ctx, u.ID) // compensate: the system account was rolled back by the agent
			s.auditLog(r, p, "account.create", "user", u.Username, "error", map[string]any{"error": err.Error()})
			s.fail(w, r, err, p.User.Role == "admin")
			return
		}
		warnings = res.Warnings
	}
	out := map[string]any{"account": u}
	if site != nil {
		site.UserID = u.ID
		d, more, err := s.addDomain(ctx, p, *site, u, nil)
		if err != nil {
			s.undoAccount(ctx, p, u)
			s.auditLog(r, p, "account.create", "user", u.Username, "error", map[string]any{"error": err.Error(), "domain": site.Name})
			s.fail(w, r, err, p.User.Role == "admin")
			return
		}
		warnings = append(warnings, more...)
		out["domain"] = s.viewOf(ctx, d)
		s.auditLog(r, p, "domain.create", "domain", d.Name, "success", map[string]any{"type": d.Type})
	}
	out["warnings"] = warnings
	s.auditLog(r, p, "account.create", "user", idStr(u.ID), "success", map[string]any{"username": u.Username, "role": u.Role})
	writeJSON(w, 201, out)
}

// primaryDomain prepares the first domain of a new hosting account (the owner is filled in later).
// It returns store.ErrConflict when the name is in use.
func (s *Server) primaryDomain(ctx context.Context, p *principal, raw string) (*store.Domain, error) {
	name, err := validate.Domain(raw)
	if err != nil {
		return nil, err
	}
	switch _, err := s.Store.GetDomainByName(ctx, name); {
	case err == nil:
		return nil, store.ErrConflict
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	versions, err := s.phpVersions(ctx, p)
	if err != nil {
		return nil, err
	}
	d := &store.Domain{Name: name, Type: "primary", WWWMode: "none", DocRoot: "domains/" + name + "/public_html"}
	if versions.Default != "" {
		d.PHPVersion = &versions.Default
	}
	return d, nil
}

// undoAccount removes a hosting account whose creation could not be completed. It runs even when
// the request was cancelled; what cannot be removed stays listed, so it can be deleted by hand.
func (s *Server) undoAccount(ctx context.Context, p *principal, u *store.User) {
	ctx = context.WithoutCancel(ctx)
	if err := s.Agent.Call(ctx, proto.ActAccountDelete, p.actor(), proto.AccountDeleteArgs{Username: u.Username, UID: *u.UID}, nil); err != nil {
		s.Log.Warn("account: removing an incomplete account failed", "account", u.Username, "err", err)
		return
	}
	if err := s.Store.DeleteUser(ctx, u.ID); err != nil {
		s.Log.Warn("account: removing an incomplete account failed", "account", u.Username, "err", err)
	}
}

func (rt *router) accountPatch(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	t := rt.loadTarget(w, r, p, auth.AccountManage)
	if t == nil {
		return
	}
	var req struct {
		PackageID         *int64 `json:"package_id"`
		ResellerPackageID *int64 `json:"reseller_package_id"` // administrators, for resellers; 0 removes it
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if req.ResellerPackageID != nil && req.PackageID == nil {
		rt.setResellerPackage(w, r, p, t, *req.ResellerPackageID)
		return
	}
	if req.PackageID == nil || req.ResellerPackageID != nil {
		s.fail(w, r, fmt.Errorf("%w: give either package_id or reseller_package_id", validate.ErrInvalid), false)
		return
	}
	pkg, err := rt.usablePackage(ctx, p.User, *req.PackageID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if t.Role != "user" {
		s.fail(w, r, fmt.Errorf("%w: only hosting accounts have packages", validate.ErrInvalid), false)
		return
	}
	if p.User.Role == "reseller" { // administrators may exceed a reseller's allowance on purpose
		if err := rt.checkPlanChange(ctx, t, pkg); err != nil {
			rt.failQuota(w, r, err)
			return
		}
	}
	old := t.PackageID
	if err := s.Store.SetUserPackage(ctx, t.ID, &pkg.ID); err != nil {
		s.fail(w, r, err, false)
		return
	}
	var res proto.ActionResult
	if err := s.Agent.Call(ctx, proto.ActAccountLimits, p.actor(), proto.AccountLimitsArgs{
		Username: t.Username, UID: *t.UID, Limits: limitsOf(pkg)}, &res); err != nil {
		_ = s.Store.SetUserPackage(ctx, t.ID, old) // revert
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "account.package", "user", idStr(t.ID), "success", map[string]any{"package_id": pkg.ID})
	u, _ := s.Store.GetUser(ctx, t.ID)
	writeJSON(w, 200, map[string]any{"account": u, "warnings": res.Warnings})
}

func (rt *router) accountSuspend(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	t := rt.loadTarget(w, r, p, auth.AccountManage)
	if t == nil {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := readJSON(r, &req); err != nil {
			s.fail(w, r, err, false)
			return
		}
	}
	if len(req.Reason) > 200 {
		s.fail(w, r, fmt.Errorf("%w: reason too long", validate.ErrInvalid), false)
		return
	}
	if t.Role == "user" && t.UID != nil {
		if err := s.Agent.Call(ctx, proto.ActAccountSuspend, p.actor(), proto.AccountRefArgs{Username: t.Username, UID: *t.UID}, nil); err != nil {
			s.fail(w, r, err, p.User.Role == "admin")
			return
		}
	}
	if err := s.Store.SetUserStatus(ctx, t.ID, "suspended", &req.Reason); err != nil {
		s.fail(w, r, err, false)
		return
	}
	_ = s.Store.DeleteUserSessions(ctx, t.ID)
	var warnings []string
	if fresh, err := s.Store.GetUser(ctx, t.ID); err == nil { // websites answer 503; FTP and SSH logins are revoked
		warnings = s.syncAccountWeb(ctx, p, fresh)
		warnings = append(warnings, s.syncAccess(ctx, p, fresh)...)
	}
	s.auditLog(r, p, "account.suspend", "user", idStr(t.ID), "success", map[string]any{"reason": req.Reason})
	writeJSON(w, 200, map[string]any{"status": "suspended", "warnings": warnings})
}

func (rt *router) accountUnsuspend(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	t := rt.loadTarget(w, r, p, auth.AccountManage)
	if t == nil {
		return
	}
	if t.Role == "user" && t.UID != nil {
		if err := s.Agent.Call(ctx, proto.ActAccountUnsuspend, p.actor(), proto.AccountRefArgs{Username: t.Username, UID: *t.UID}, nil); err != nil {
			s.fail(w, r, err, p.User.Role == "admin")
			return
		}
	}
	if err := s.Store.SetUserStatus(ctx, t.ID, "active", nil); err != nil {
		s.fail(w, r, err, false)
		return
	}
	var warnings []string
	if fresh, err := s.Store.GetUser(ctx, t.ID); err == nil {
		warnings = s.syncAccountWeb(ctx, p, fresh)
		warnings = append(warnings, s.syncAccess(ctx, p, fresh)...)
	}
	s.auditLog(r, p, "account.unsuspend", "user", idStr(t.ID), "success", nil)
	writeJSON(w, 200, map[string]any{"status": "active", "warnings": warnings})
}

// accountDelete is a two-step operation: mark pending_delete, remove the system account, then
// drop the row. If the agent fails the row stays pending_delete so the call can simply be repeated.
func (rt *router) accountDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	t := rt.loadTarget(w, r, p, auth.AccountManage)
	if t == nil {
		return
	}
	if n, err := s.Store.CountUsersByParent(ctx, t.ID); err == nil && n > 0 {
		writeProblem(w, 409, "conflict", "Conflict", "account still owns customer accounts; delete or reassign them first", nil)
		return
	}
	keep := r.URL.Query().Get("keep_home") == "true"
	if err := s.Store.SetUserStatus(ctx, t.ID, "pending_delete", nil); err != nil {
		s.fail(w, r, err, false)
		return
	}
	_ = s.Store.DeleteUserSessions(ctx, t.ID)
	if err := s.cleanupAccountData(ctx, p, t); err != nil { // databases, database users, DNS zones
		s.auditLog(r, p, "account.delete", "user", idStr(t.ID), "error", map[string]any{"error": err.Error()})
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	if t.UID != nil {
		if err := s.Agent.Call(ctx, proto.ActAccountDelete, p.actor(), proto.AccountDeleteArgs{Username: t.Username, UID: *t.UID, KeepHome: keep}, nil); err != nil {
			s.auditLog(r, p, "account.delete", "user", idStr(t.ID), "error", map[string]any{"error": err.Error()})
			s.fail(w, r, err, p.User.Role == "admin")
			return
		}
	}
	if err := s.Store.DeleteUser(ctx, t.ID); err != nil {
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "account.delete", "user", idStr(t.ID), "success", map[string]any{"username": t.Username})
	w.WriteHeader(http.StatusNoContent)
}
