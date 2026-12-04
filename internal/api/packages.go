package api

import (
	"fmt"
	"net/http"
	"regexp"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

var rePkgName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}$`)

// validatePackage enforces ranges. Admin-only features cannot be granted by resellers.
func validatePackage(p *store.Package, actor *store.User) error {
	if !rePkgName.MatchString(p.Name) {
		return fmt.Errorf("%w: name must be 1-40 chars (letters, digits, space, . _ -)", validate.ErrInvalid)
	}
	for _, c := range []struct {
		f  string
		v  int64
		hi int64
	}{
		{"disk_mb", p.DiskMB, 1 << 30}, {"bandwidth_mb", p.BandwidthMB, 1 << 40}, {"inodes", p.Inodes, 1 << 40},
		{"max_domains", p.MaxDomains, 1 << 20}, {"max_subdomains", p.MaxSubdomains, 1 << 20}, {"max_aliases", p.MaxAliases, 1 << 20},
		{"max_databases", p.MaxDatabases, 1 << 20}, {"max_mailboxes", p.MaxMailboxes, 1 << 20}, {"max_forwarders", p.MaxForwarders, 1 << 20},
		{"max_ftp", p.MaxFTP, 1 << 20}, {"max_cron", p.MaxCron, 1 << 20}, {"max_apps", p.MaxApps, 1 << 20},
		{"cpu_percent", p.CPUPercent, 6400}, {"memory_mb", p.MemoryMB, 1 << 22}, {"max_processes", p.MaxProcesses, 1 << 20},
		{"php_max_children", p.PHPMaxChildren, 10000}, {"mail_send_per_hour", p.MailPerHour, 1 << 24},
	} {
		if err := validate.IntRange(c.f, c.v, 0, c.hi); err != nil {
			return err
		}
	}
	if err := validate.IntRange("io_weight", p.IOWeight, 1, 10000); err != nil {
		return err
	}
	if p.Isolation != "shared" && p.Isolation != "dedicated" {
		return fmt.Errorf("%w: isolation must be shared or dedicated", validate.ErrInvalid)
	}
	if actor.Role != "admin" && (p.AllowShell || p.Isolation == "dedicated") {
		return fmt.Errorf("%w: only administrators may enable shell access or dedicated isolation", validate.ErrInvalid)
	}
	return nil
}

func (rt *router) packageList(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.PackageManage, nil) {
		return
	}
	ps, err := rt.s.Store.ListPackages(r.Context(), p.User)
	if err == nil {
		var manage bool
		if manage, err = rt.canManagePackages(r.Context(), p.User); err == nil && !manage {
			var shared []*store.Package
			shared, err = rt.s.Store.ListSharedPackages(r.Context())
			ps = append(ps, shared...) // the plans this reseller may hand out
		}
	}
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if ps == nil {
		ps = []*store.Package{}
	}
	writeJSON(w, 200, map[string]any{"packages": ps})
}

// loadPackage returns a package the actor owns (admin: any). Foreign packages look like 404.
func (rt *router) loadPackage(w http.ResponseWriter, r *http.Request, p *principal) *store.Package {
	if !rt.can(w, r, p, auth.PackageManage, nil) {
		return nil
	}
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil
	}
	pkg, err := rt.s.Store.GetPackage(r.Context(), id)
	if err != nil || (p.User.Role != "admin" && pkg.OwnerID != p.User.ID) {
		writeProblem(w, 404, "not_found", "Not found", "", nil)
		return nil
	}
	return pkg
}

func (rt *router) packageGet(w http.ResponseWriter, r *http.Request, p *principal) {
	if pkg := rt.loadPackage(w, r, p); pkg != nil {
		writeJSON(w, 200, map[string]any{"package": pkg})
	}
}

func (rt *router) packageCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.PackageManage, nil) || !rt.requirePackageManagement(w, r, p) {
		return
	}
	req := store.DefaultPackage(p.User.ID, "")
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	req.OwnerID = p.User.ID // never trust the body for ownership
	if err := validatePackage(&req, p.User); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	pkg, err := rt.s.Store.CreatePackage(r.Context(), req)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.s.auditLog(r, p, "package.create", "package", idStr(pkg.ID), "success", map[string]any{"name": pkg.Name})
	writeJSON(w, 201, map[string]any{"package": pkg})
}

func (rt *router) packageUpdate(w http.ResponseWriter, r *http.Request, p *principal) {
	cur := rt.loadPackage(w, r, p)
	if cur == nil || !rt.requirePackageManagement(w, r, p) {
		return
	}
	req := *cur
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	req.ID, req.OwnerID = cur.ID, cur.OwnerID
	if err := validatePackage(&req, p.User); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if p.User.Role == "reseller" {
		if err := rt.checkPackageEdit(r.Context(), p.User.ID, cur, &req); err != nil {
			rt.failQuota(w, r, err)
			return
		}
	}
	pkg, err := rt.s.Store.UpdatePackage(r.Context(), cur.ID, req)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	// Limits of existing accounts are NOT changed implicitly: they are re-applied per account
	// via PATCH /accounts/{id} or `hostrixctl local reconcile` (Phase 3) to avoid mass changes.
	rt.s.auditLog(r, p, "package.update", "package", idStr(pkg.ID), "success", nil)
	writeJSON(w, 200, map[string]any{"package": pkg})
}

func (rt *router) packageDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	pkg := rt.loadPackage(w, r, p)
	if pkg == nil || !rt.requirePackageManagement(w, r, p) {
		return
	}
	if err := rt.s.Store.DeletePackage(r.Context(), pkg.ID); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.s.auditLog(r, p, "package.delete", "package", idStr(pkg.ID), "success", nil)
	w.WriteHeader(http.StatusNoContent)
}
