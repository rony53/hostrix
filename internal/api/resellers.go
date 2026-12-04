package api

// Reseller packages (made by administrators) and the limits they put on resellers.

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

// errQuota marks a refusal because a reseller allowance would be exceeded.
var errQuota = errors.New("quota exceeded")

func quotaErr(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errQuota}, args...)...)
}

// failQuota answers 403 for an exceeded allowance and handles every other error as usual.
func (rt *router) failQuota(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errQuota) {
		writeProblem(w, 403, "quota_exceeded", "Quota exceeded", err.Error(), nil)
		return
	}
	rt.s.fail(w, r, err, false)
}

// resellerLimits returns nil for a user without reseller limits (administrators).
func (rt *router) resellerLimits(ctx context.Context, userID int64) (*store.ResellerLimits, error) {
	lim, err := rt.s.Store.GetResellerLimits(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return lim, err
}

// checkAllowance refuses a change of what a reseller has handed out. diskDelta and bwDelta are the
// change in MB; unlimitedDisk and unlimitedBW say that an unlimited plan would be handed out.
func checkAllowance(lim *store.ResellerLimits, used *store.ResellerUsage, diskDelta, bwDelta int64, unlimitedDisk, unlimitedBW bool) error {
	if lim.AllowOvercommit {
		return nil
	}
	for _, c := range []struct {
		what            string
		max, used, more int64
		unlimited       bool
	}{
		{"disk", lim.MaxDiskMB, used.DiskMB, diskDelta, unlimitedDisk},
		{"bandwidth", lim.MaxBandwidthMB, used.BandwidthMB, bwDelta, unlimitedBW},
	} {
		if c.max == 0 {
			continue
		}
		if c.unlimited {
			return quotaErr("a package with unlimited %s cannot be used under a reseller %s allowance", c.what, c.what)
		}
		if c.more > 0 && c.used+c.more > c.max {
			return quotaErr("reseller %s allocation of %d MB would be exceeded", c.what, c.max)
		}
	}
	return nil
}

// checkResellerQuota enforces the limits for an account created under `parent` (pkg is nil for
// accounts without hosting).
func (rt *router) checkResellerQuota(ctx context.Context, parent int64, pkg *store.Package) error {
	lim, err := rt.resellerLimits(ctx, parent)
	if lim == nil {
		return err
	}
	used, err := rt.s.Store.ResellerUsage(ctx, parent)
	if err != nil {
		return err
	}
	if lim.MaxAccounts > 0 && used.Accounts >= lim.MaxAccounts {
		return quotaErr("reseller account limit of %d reached", lim.MaxAccounts)
	}
	if pkg == nil {
		return nil
	}
	return checkAllowance(lim, used, pkg.DiskMB, pkg.BandwidthMB, pkg.DiskMB == 0, pkg.BandwidthMB == 0)
}

// checkPlanChange enforces the allowance when a customer of a reseller moves to another plan.
func (rt *router) checkPlanChange(ctx context.Context, t *store.User, next *store.Package) error {
	if t.ParentID == nil {
		return nil
	}
	lim, err := rt.resellerLimits(ctx, *t.ParentID)
	if lim == nil {
		return err
	}
	used, err := rt.s.Store.ResellerUsage(ctx, *t.ParentID)
	if err != nil {
		return err
	}
	var disk, bw int64
	if t.PackageID != nil {
		old, err := rt.s.Store.GetPackage(ctx, *t.PackageID)
		if err != nil {
			return err
		}
		disk, bw = old.DiskMB, old.BandwidthMB
	}
	return checkAllowance(lim, used, next.DiskMB-disk, next.BandwidthMB-bw, next.DiskMB == 0, next.BandwidthMB == 0)
}

// checkPackageEdit stops a reseller from growing a plan that its customers already have beyond the
// reseller's allowance.
func (rt *router) checkPackageEdit(ctx context.Context, reseller int64, cur, next *store.Package) error {
	lim, err := rt.resellerLimits(ctx, reseller)
	if lim == nil {
		return err
	}
	n, err := rt.s.Store.CountPackageUsers(ctx, reseller, cur.ID)
	if err != nil || n == 0 {
		return err
	}
	used, err := rt.s.Store.ResellerUsage(ctx, reseller)
	if err != nil {
		return err
	}
	// a value that does not grow stays allowed, so a reseller over a lowered limit can still shrink
	return checkAllowance(lim, used, (next.DiskMB-cur.DiskMB)*n, (next.BandwidthMB-cur.BandwidthMB)*n,
		next.DiskMB == 0 && cur.DiskMB != 0, next.BandwidthMB == 0 && cur.BandwidthMB != 0)
}

// canManagePackages reports whether the actor may create and change hosting plans.
func (rt *router) canManagePackages(ctx context.Context, u *store.User) (bool, error) {
	if u.Role == "admin" {
		return true, nil
	}
	lim, err := rt.resellerLimits(ctx, u.ID)
	return lim == nil || lim.CanManagePackages, err
}

// requirePackageManagement answers 403 for a reseller that may not make its own hosting plans.
func (rt *router) requirePackageManagement(w http.ResponseWriter, r *http.Request, p *principal) bool {
	ok, err := rt.canManagePackages(r.Context(), p.User)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return false
	}
	if !ok {
		rt.s.auditLog(r, p, string(auth.PackageManage), "", "", "denied", nil)
		writeProblem(w, 403, "forbidden", "Forbidden", "your reseller package does not allow managing hosting packages", nil)
	}
	return ok
}

// usablePackage returns a hosting plan the actor may put an account on: any for administrators, the
// reseller's own, and the administrators' ordinary plans for a reseller that may not make plans.
// Unknown and foreign plans give the same error.
func (rt *router) usablePackage(ctx context.Context, actor *store.User, id int64) (*store.Package, error) {
	unknown := fmt.Errorf("%w: unknown package_id", validate.ErrInvalid)
	pkg, err := rt.s.Store.GetPackage(ctx, id)
	if err != nil {
		return nil, unknown
	}
	if actor.Role == "admin" || pkg.OwnerID == actor.ID {
		return pkg, nil
	}
	manage, err := rt.canManagePackages(ctx, actor)
	if err != nil {
		return nil, err
	}
	if !manage {
		shared, err := rt.s.Store.ListSharedPackages(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range shared {
			if p.ID == id {
				return p, nil
			}
		}
	}
	return nil, unknown
}

// ---- reseller packages (administrators) ----

func validateResellerPackage(p *store.ResellerPackage) error {
	if !rePkgName.MatchString(p.Name) {
		return fmt.Errorf("%w: name must be 1-40 chars (letters, digits, space, . _ -)", validate.ErrInvalid)
	}
	for _, c := range []struct {
		f     string
		v, hi int64
	}{{"max_accounts", p.MaxAccounts, 1 << 20}, {"max_disk_mb", p.MaxDiskMB, 1 << 40}, {"max_bandwidth_mb", p.MaxBandwidthMB, 1 << 50}} {
		if err := validate.IntRange(c.f, c.v, 0, c.hi); err != nil {
			return err
		}
	}
	return nil
}

func (rt *router) resellerPackageList(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	ps, err := rt.s.Store.ListResellerPackages(r.Context())
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	writeJSON(w, 200, map[string]any{"reseller_packages": ps})
}

func (rt *router) resellerPackageCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	req := store.ResellerPackage{CanManagePackages: true, CanImpersonate: true}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if err := validateResellerPackage(&req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	pkg, err := rt.s.Store.CreateResellerPackage(r.Context(), req)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.s.auditLog(r, p, "reseller_package.create", "reseller_package", idStr(pkg.ID), "success", map[string]any{"name": pkg.Name})
	writeJSON(w, 201, map[string]any{"reseller_package": pkg})
}

func (rt *router) resellerPackageUpdate(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	cur, err := rt.s.Store.GetResellerPackage(r.Context(), id)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	req := *cur
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if err := validateResellerPackage(&req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	pkg, err := rt.s.Store.UpdateResellerPackage(r.Context(), id, req)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.s.auditLog(r, p, "reseller_package.update", "reseller_package", idStr(id), "success", nil)
	writeJSON(w, 200, map[string]any{"reseller_package": pkg})
}

func (rt *router) resellerPackageDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if err := rt.s.Store.DeleteResellerPackage(r.Context(), id); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.s.auditLog(r, p, "reseller_package.delete", "reseller_package", idStr(id), "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

// resellerOverview shows a reseller's limits and what it has handed out, to the reseller itself and
// to administrators.
func (rt *router) resellerOverview(w http.ResponseWriter, r *http.Request, p *principal) {
	t := rt.loadTarget(w, r, p, auth.AccountView)
	if t == nil {
		return
	}
	if t.Role != "reseller" {
		rt.s.fail(w, r, fmt.Errorf("%w: this account is not a reseller", validate.ErrInvalid), false)
		return
	}
	lim, err := rt.resellerLimits(r.Context(), t.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if lim == nil {
		lim = &store.ResellerLimits{UserID: t.ID, CanManagePackages: true, CanImpersonate: true}
	}
	used, err := rt.s.Store.ResellerUsage(r.Context(), t.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	writeJSON(w, 200, map[string]any{"limits": lim, "used": used})
}

// setResellerPackage handles PATCH /accounts/{id} {"reseller_package_id": n}; 0 removes it.
func (rt *router) setResellerPackage(w http.ResponseWriter, r *http.Request, p *principal, t *store.User, id int64) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	if t.Role != "reseller" {
		rt.s.fail(w, r, fmt.Errorf("%w: only resellers have reseller packages", validate.ErrInvalid), false)
		return
	}
	var pkg *int64
	if id != 0 {
		if _, err := rt.s.Store.GetResellerPackage(r.Context(), id); err != nil {
			rt.s.fail(w, r, fmt.Errorf("%w: unknown reseller_package_id", validate.ErrInvalid), false)
			return
		}
		pkg = &id
	}
	if err := rt.s.Store.SetResellerPackage(r.Context(), t.ID, pkg); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.s.auditLog(r, p, "account.reseller_package", "user", idStr(t.ID), "success", map[string]any{"reseller_package_id": id})
	writeJSON(w, 200, map[string]any{"account": t})
}
