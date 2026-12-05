package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
	"github.com/hostrix/hostrix/internal/webspec"
)

// ---- account / domain loading ----

// hostingAccount resolves the account a request acts on: the caller itself, or ?account_id=N
// for administrators and resellers (policy AccountView). Non-hosting accounts are refused.
func (rt *router) hostingAccount(w http.ResponseWriter, r *http.Request, p *principal) *store.User {
	target := p.User
	if v := r.URL.Query().Get("account_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeProblem(w, 404, "not_found", "Not found", "", nil)
			return nil
		}
		t, err := rt.s.Store.GetUser(r.Context(), id)
		if err != nil || !rt.can(w, r, p, auth.AccountView, t) {
			if err != nil {
				writeProblem(w, 404, "not_found", "Not found", "", nil)
			}
			return nil
		}
		target = t
	}
	if target.LinuxUser == nil || target.UID == nil || target.GID == nil || target.Role != "user" {
		writeProblem(w, 422, "validation", "Validation failed", "this account has no hosting (web) service", nil)
		return nil
	}
	return target
}

func (rt *router) loadDomain(w http.ResponseWriter, r *http.Request, p *principal) (*store.Domain, *store.User) {
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	d, err := rt.s.Store.GetDomain(r.Context(), id)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	owner, err := rt.s.Store.GetUser(r.Context(), d.UserID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	if !rt.can(w, r, p, auth.AccountView, owner) {
		return nil, nil
	}
	return d, owner
}

func owner(u *store.User) proto.Owner {
	return proto.Owner{Username: u.Username, UID: *u.UID, GID: *u.GID}
}

// ---- installed PHP versions (cached briefly) ----

type phpCache struct {
	mu   sync.Mutex
	at   time.Time
	vals proto.PHPVersionsResult
}

func (s *Server) phpVersions(ctx context.Context, p *principal) (proto.PHPVersionsResult, error) {
	s.php.mu.Lock()
	defer s.php.mu.Unlock()
	if time.Since(s.php.at) >= 30*time.Second {
		var res proto.PHPVersionsResult
		if err := s.Agent.Call(ctx, proto.ActPHPVersions, p.actor(), struct{}{}, &res); err != nil {
			return res, err
		}
		s.php.at, s.php.vals = time.Now(), res
	}
	res := s.php.vals
	// the administrator's choice wins while that version is installed
	if d := s.Store.GetSetting(ctx, settingPHPDefault, ""); contains(res.Versions, d) {
		res.Default = d
	}
	return res, nil
}

func (rt *router) phpVersionsHandler(w http.ResponseWriter, r *http.Request, p *principal) {
	res, err := rt.s.phpVersions(r.Context(), p)
	if err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	writeJSON(w, 200, map[string]any{"versions": res.Versions, "default": res.Default, "editable_settings": webspec.PHPSettingKeys()})
}

// ---- spec building and sync ----

func (s *Server) poolChildren(ctx context.Context, o *store.User) int {
	if o.PackageID != nil {
		if pkg, err := s.Store.GetPackage(ctx, *o.PackageID); err == nil && pkg.PHPMaxChildren > 0 {
			return int(min(pkg.PHPMaxChildren, 1000))
		}
	}
	return 5
}

type specOpts struct {
	dropPools   []string
	previewPage bool      // first apply of a new domain
	warnings    *[]string // if set, receives the agent's warnings
}

// webSpec assembles the complete desired state of d's vhost from the database.
func (s *Server) webSpec(ctx context.Context, d *store.Domain, o *store.User, opts specOpts) (*proto.DomainSpec, error) {
	spec := &proto.DomainSpec{Owner: owner(o), Name: d.Name, DocRoot: d.DocRoot, WWWMode: d.WWWMode,
		IncludeWWW: d.Type == "primary" || d.Type == "addon", Suspended: o.Status != "active", DropPools: opts.dropPools, PreviewPage: opts.previewPage}
	if spec.WWWMode == "" {
		spec.WWWMode = "none"
	}
	aliases, err := s.Store.ListChildren(ctx, d.ID, "alias")
	if err != nil {
		return nil, err
	}
	for _, a := range aliases {
		spec.Aliases = append(spec.Aliases, a.Name)
	}
	if d.PHPVersion != nil && *d.PHPVersion != "" {
		spec.PHPVersion = *d.PHPVersion
		spec.PoolMaxChildren = s.poolChildren(ctx, o)
		own, err := s.Store.GetPHPSettings(ctx, d.ID)
		if err != nil {
			return nil, err
		}
		spec.PHPSettings = s.effectivePHP(ctx, own)
	}
	spec.ProxyPort = s.proxyPort(ctx, d.ID)
	spec.WAFOff = !d.WAFEnabled
	if _, err := s.Store.GetCertificate(ctx, d.ID); err == nil {
		spec.SSL = true
		spec.ForceHTTPS = d.ForceHTTPS
	}
	rds, err := s.Store.ListRedirects(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	for _, r := range rds {
		spec.Redirects = append(spec.Redirects, proto.Redirect{Path: r.SourcePath, Target: r.TargetURL, Code: r.Code, KeepPath: r.KeepPath})
	}
	eps, err := s.Store.ListErrorPages(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	for _, e := range eps {
		spec.ErrorPages = append(spec.ErrorPages, proto.ErrorPage{Code: e.Code, Path: e.Path})
	}
	if d.HotlinkEnabled {
		var allowed []string
		_ = json.Unmarshal([]byte(d.HotlinkAllowed), &allowed)
		spec.Hotlink = &proto.Hotlink{Allowed: allowed, Extensions: splitCSV(d.HotlinkExtensions)}
	}
	pds, err := s.Store.ListProtectedDirs(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	for _, pd := range pds {
		ppd := proto.ProtectedDir{Path: pd.Path, Realm: pd.Realm}
		for _, u := range pd.Users {
			ppd.Users = append(ppd.Users, proto.HtUser{Name: u.Username, Hash: u.PasswordHash})
		}
		spec.ProtectedDirs = append(spec.ProtectedDirs, ppd)
	}
	return spec, nil
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// syncDomain applies d (or, for an alias, its parent) and records the outcome on the domain row.
func (s *Server) syncDomain(ctx context.Context, p *principal, d *store.Domain, o *store.User, opts specOpts) error {
	target := d
	if d.Type == "alias" && d.ParentID != nil {
		parent, err := s.Store.GetDomain(ctx, *d.ParentID)
		if err != nil {
			return err
		}
		target = parent
	}
	spec, err := s.webSpec(ctx, target, o, opts)
	if err != nil {
		return err
	}
	// an alias shares its parent's vhost, so both rows carry the same status
	mark := func(status string, detail *string) {
		_ = s.Store.SetDomainStatus(ctx, target.ID, status, detail)
		if d.ID != target.ID {
			_ = s.Store.SetDomainStatus(ctx, d.ID, status, detail)
		}
	}
	var res proto.ActionResult
	if err := s.Agent.Call(ctx, proto.ActDomainApply, p.actor(), spec, &res); err != nil {
		msg := err.Error()
		mark("error", &msg)
		return err
	}
	if opts.warnings != nil {
		*opts.warnings = append(*opts.warnings, res.Warnings...)
	}
	status := "active"
	if o.Status != "active" {
		status = "suspended"
	}
	mark(status, nil)
	return nil
}

// syncAccountWeb re-applies every vhost of an account (suspend/unsuspend, package changes).
func (s *Server) syncAccountWeb(ctx context.Context, p *principal, o *store.User) []string {
	var warnings []string
	if o.LinuxUser == nil {
		return nil
	}
	ds, err := s.Store.ListDomains(ctx, o.ID)
	if err != nil {
		return []string{err.Error()}
	}
	for _, d := range ds {
		if d.Type == "alias" {
			continue
		}
		if err := s.syncDomain(ctx, p, d, o, specOpts{}); err != nil {
			warnings = append(warnings, d.Name+": "+err.Error())
		}
	}
	return warnings
}

// ---- views ----

type certView struct {
	Type      string   `json:"type"`
	Status    string   `json:"status"`
	NotAfter  string   `json:"not_after"`
	SANs      []string `json:"sans"`
	AutoRenew bool     `json:"auto_renew"`
	LastError *string  `json:"last_error"`
}

type domainView struct {
	*store.Domain
	Aliases     []string  `json:"aliases"`
	Certificate *certView `json:"certificate"`
}

func (s *Server) viewOf(ctx context.Context, d *store.Domain) domainView {
	v := domainView{Domain: d, Aliases: []string{}}
	if kids, err := s.Store.ListChildren(ctx, d.ID, "alias"); err == nil {
		for _, k := range kids {
			v.Aliases = append(v.Aliases, k.Name)
		}
	}
	if c, err := s.Store.GetCertificate(ctx, d.ID); err == nil {
		var sans []string
		_ = json.Unmarshal([]byte(c.SANs), &sans)
		v.Certificate = &certView{Type: c.Type, Status: c.Status, NotAfter: c.NotAfter, SANs: sans, AutoRenew: c.AutoRenew, LastError: c.LastError}
	}
	return v
}

func (rt *router) domainList(w http.ResponseWriter, r *http.Request, p *principal) {
	target := rt.hostingAccount(w, r, p)
	if target == nil {
		return
	}
	ds, err := rt.s.Store.ListDomains(r.Context(), target.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	out := make([]domainView, 0, len(ds))
	for _, d := range ds {
		out = append(out, rt.s.viewOf(r.Context(), d))
	}
	writeJSON(w, 200, map[string]any{"domains": out})
}

func (rt *router) domainGet(w http.ResponseWriter, r *http.Request, p *principal) {
	d, _ := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	writeJSON(w, 200, map[string]any{"domain": rt.s.viewOf(r.Context(), d)})
}

// ---- create ----

type createDomainReq struct {
	Name       string  `json:"name"`
	Type       string  `json:"type"`
	ParentID   *int64  `json:"parent_id"`
	DocRoot    *string `json:"docroot"`
	PHPVersion *string `json:"php_version"`
}

func limitOf(pkg *store.Package, f func(*store.Package) int64) int64 {
	if pkg == nil {
		return 0
	}
	return f(pkg)
}

func (rt *router) domainCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	var req createDomainReq
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	name, err := validate.Domain(req.Name)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	switch req.Type {
	case "primary", "addon", "subdomain", "alias":
	default:
		s.fail(w, r, fmt.Errorf("%w: type must be primary, addon, subdomain or alias", validate.ErrInvalid), false)
		return
	}
	var pkg *store.Package
	if o.PackageID != nil {
		pkg, _ = s.Store.GetPackage(ctx, *o.PackageID)
	}
	quota := func(types []string, limit int64, what string) bool {
		if limit == 0 {
			return true
		}
		n, err := s.Store.CountDomains(ctx, o.ID, types...)
		if err != nil || int64(n) >= limit {
			writeProblem(w, 403, "quota_exceeded", "Quota exceeded", fmt.Sprintf("your package allows %d %s", limit, what), nil)
			return false
		}
		return true
	}

	d := store.Domain{UserID: o.ID, Name: name, Type: req.Type, WWWMode: "none"}
	var parent *store.Domain
	switch req.Type {
	case "primary", "addon":
		if !quota([]string{"primary", "addon"}, limitOf(pkg, func(p *store.Package) int64 { return p.MaxDomains }), "domains") {
			return
		}
		if req.Type == "primary" {
			if n, _ := s.Store.CountDomains(ctx, o.ID, "primary"); n > 0 {
				writeProblem(w, 409, "conflict", "Conflict", "this account already has a primary domain; add the new one as an addon domain", nil)
				return
			}
		}
		d.DocRoot = "domains/" + name + "/public_html" // every site: ~/domains/<domain>/public_html
	case "subdomain", "alias":
		if req.ParentID == nil {
			s.fail(w, r, fmt.Errorf("%w: parent_id is required", validate.ErrInvalid), false)
			return
		}
		pd, err := s.Store.GetDomain(ctx, *req.ParentID)
		if err != nil || pd.UserID != o.ID {
			s.fail(w, r, fmt.Errorf("%w: unknown parent_id", validate.ErrInvalid), false)
			return
		}
		parent = pd
		d.ParentID = &pd.ID
		if req.Type == "subdomain" {
			if pd.Type != "primary" && pd.Type != "addon" || !strings.HasSuffix(name, "."+pd.Name) {
				s.fail(w, r, fmt.Errorf("%w: a subdomain must end with .%s", validate.ErrInvalid, pd.Name), false)
				return
			}
			if !quota([]string{"subdomain"}, limitOf(pkg, func(p *store.Package) int64 { return p.MaxSubdomains }), "subdomains") {
				return
			}
			d.DocRoot = "domains/" + name + "/public_html"
		} else {
			if pd.Type == "alias" {
				s.fail(w, r, fmt.Errorf("%w: an alias cannot point to another alias", validate.ErrInvalid), false)
				return
			}
			if !quota([]string{"alias"}, limitOf(pkg, func(p *store.Package) int64 { return p.MaxAliases }), "alias domains") {
				return
			}
			d.DocRoot = pd.DocRoot
		}
	}
	if req.DocRoot != nil && req.Type != "alias" {
		dr, err := webspec.ValidateRelDir("docroot", *req.DocRoot)
		if err != nil {
			s.fail(w, r, err, false)
			return
		}
		d.DocRoot = dr
	}
	if req.Type != "alias" {
		versions, err := s.phpVersions(ctx, p)
		if err != nil {
			s.fail(w, r, err, p.User.Role == "admin")
			return
		}
		switch {
		case req.PHPVersion == nil:
			if versions.Default != "" {
				v := versions.Default
				d.PHPVersion = &v
			}
		case *req.PHPVersion == "" || *req.PHPVersion == "none":
		case contains(versions.Versions, *req.PHPVersion):
			v := *req.PHPVersion
			d.PHPVersion = &v
		default:
			s.fail(w, r, fmt.Errorf("%w: PHP %s is not installed", validate.ErrInvalid, *req.PHPVersion), false)
			return
		}
	}

	created, warnings, err := s.addDomain(ctx, p, d, o, parent)
	if err != nil {
		s.auditLog(r, p, "domain.create", "domain", name, "error", map[string]any{"error": err.Error()})
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "domain.create", "domain", name, "success", map[string]any{"type": req.Type})
	writeJSON(w, 201, map[string]any{"domain": s.viewOf(ctx, created), "warnings": warnings})
}

// addDomain stores a validated domain and sets up its web server, certificate and DNS. When the web
// server cannot be configured nothing is left behind; later steps only produce warnings.
func (s *Server) addDomain(ctx context.Context, p *principal, d store.Domain, o *store.User, parent *store.Domain) (*store.Domain, []string, error) {
	created, err := s.Store.CreateDomain(ctx, d)
	if err != nil {
		return nil, nil, err
	}
	var warnings []string
	if err := s.syncDomain(ctx, p, created, o, specOpts{previewPage: created.Type != "alias", warnings: &warnings}); err != nil {
		_ = s.Store.DeleteDomain(ctx, created.ID)
		if parent != nil && created.Type == "alias" {
			_ = s.syncDomain(ctx, p, parent, o, specOpts{}) // restore the parent's previous state
		}
		return nil, nil, err
	}
	if created.Type != "alias" { // HTTPS from the first minute: self-signed until a real certificate is issued
		if err := s.installSelfSigned(ctx, p, created, o); err != nil {
			warnings = append(warnings, "self-signed certificate could not be installed: "+err.Error())
		}
	}
	// DNS: own zone for primary/addon/alias domains, an A record in the parent zone for subdomains
	if created.Type == "subdomain" {
		if err := s.addSubdomainRecords(ctx, p, created, o); err != nil {
			warnings = append(warnings, "DNS record could not be published: "+err.Error())
		}
	} else if err := s.createZoneFor(ctx, p, created, o); err != nil {
		warnings = append(warnings, "DNS zone could not be created: "+err.Error())
	}
	created, err = s.Store.GetDomain(ctx, created.ID)
	return created, warnings, err
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// ---- patch ----

type patchDomainReq struct {
	DocRoot           *string   `json:"docroot"`
	PHPVersion        *string   `json:"php_version"`
	ForceHTTPS        *bool     `json:"force_https"`
	WWWMode           *string   `json:"www_mode"`
	HotlinkEnabled    *bool     `json:"hotlink_enabled"`
	HotlinkAllowed    *[]string `json:"hotlink_allowed"`
	HotlinkExtensions *[]string `json:"hotlink_extensions"`
}

func (rt *router) domainPatch(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	var req patchDomainReq
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if d.Type == "alias" {
		s.fail(w, r, fmt.Errorf("%w: alias domains share the settings of their target", validate.ErrInvalid), false)
		return
	}
	old := *d
	oldPHP := ""
	if d.PHPVersion != nil {
		oldPHP = *d.PHPVersion
	}
	invalid := func(format string, a ...any) {
		s.fail(w, r, fmt.Errorf("%w: "+format, append([]any{validate.ErrInvalid}, a...)...), false)
	}

	if req.DocRoot != nil {
		dr, err := webspec.ValidateRelDir("docroot", *req.DocRoot)
		if err != nil {
			s.fail(w, r, err, false)
			return
		}
		d.DocRoot = dr
	}
	if req.PHPVersion != nil {
		versions, err := s.phpVersions(ctx, p)
		if err != nil {
			s.fail(w, r, err, p.User.Role == "admin")
			return
		}
		switch {
		case *req.PHPVersion == "" || *req.PHPVersion == "none":
			d.PHPVersion = nil
		case contains(versions.Versions, *req.PHPVersion):
			v := *req.PHPVersion
			d.PHPVersion = &v
		default:
			invalid("PHP %s is not installed", *req.PHPVersion)
			return
		}
	}
	if req.WWWMode != nil {
		switch *req.WWWMode {
		case "none", "add_www", "strip_www":
			d.WWWMode = *req.WWWMode
		default:
			invalid("www_mode must be none, add_www or strip_www")
			return
		}
	}
	if req.ForceHTTPS != nil {
		if *req.ForceHTTPS {
			if _, err := s.Store.GetCertificate(ctx, d.ID); err != nil {
				invalid("force_https requires a certificate; issue or upload one first")
				return
			}
		}
		d.ForceHTTPS = *req.ForceHTTPS
	}
	if req.HotlinkEnabled != nil {
		d.HotlinkEnabled = *req.HotlinkEnabled
	}
	if req.HotlinkAllowed != nil {
		for _, h := range *req.HotlinkAllowed {
			if _, err := validate.Domain(h); err != nil {
				s.fail(w, r, err, false)
				return
			}
		}
		b, _ := json.Marshal(*req.HotlinkAllowed)
		d.HotlinkAllowed = string(b)
	}
	if req.HotlinkExtensions != nil {
		d.HotlinkExtensions = strings.Join(*req.HotlinkExtensions, ",")
	}
	if d.HotlinkEnabled {
		h := proto.Hotlink{Extensions: splitCSV(d.HotlinkExtensions)}
		_ = json.Unmarshal([]byte(d.HotlinkAllowed), &h.Allowed)
		if err := webspec.ValidateSpec(&proto.DomainSpec{Name: d.Name, DocRoot: d.DocRoot, WWWMode: "none", Hotlink: &h}); err != nil {
			s.fail(w, r, err, false)
			return
		}
	}
	if err := s.Store.SaveDomain(ctx, d); err != nil {
		s.fail(w, r, err, false)
		return
	}
	opts := specOpts{}
	newPHP := ""
	if d.PHPVersion != nil {
		newPHP = *d.PHPVersion
	}
	if oldPHP != "" && oldPHP != newPHP {
		if inUse, _ := s.Store.PHPVersionInUse(ctx, o.ID, oldPHP, d.ID); !inUse {
			opts.dropPools = []string{oldPHP}
		}
	}
	if err := s.syncDomain(ctx, p, d, o, opts); err != nil {
		_ = s.Store.SaveDomain(ctx, &old) // revert to the last known-good state
		s.auditLog(r, p, "domain.update", "domain", d.Name, "error", map[string]any{"error": err.Error()})
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "domain.update", "domain", d.Name, "success", nil)
	d, _ = s.Store.GetDomain(ctx, d.ID)
	writeJSON(w, 200, map[string]any{"domain": s.viewOf(ctx, d)})
}

// domainSync re-applies a domain (retry after an error, or after files were moved around).
func (rt *router) domainSync(w http.ResponseWriter, r *http.Request, p *principal) {
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	if err := rt.s.syncDomain(r.Context(), p, d, o, specOpts{}); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	d, _ = rt.s.Store.GetDomain(r.Context(), d.ID)
	writeJSON(w, 200, map[string]any{"domain": rt.s.viewOf(r.Context(), d)})
}

func (rt *router) domainFixPerms(w http.ResponseWriter, r *http.Request, p *principal) {
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	if err := rt.s.Agent.Call(r.Context(), proto.ActFixPerms, p.actor(), proto.FixPermsArgs{Owner: owner(o), DocRoot: d.DocRoot}, nil); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

// ---- delete ----

func (rt *router) domainDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	if s.mailBlocksDelete(ctx, d) {
		writeProblem(w, 409, "conflict", "Conflict", "turn off e-mail for this domain first", nil)
		return
	}
	// domains whose vhost disappears: d itself plus its subdomains (aliases live inside a parent's vhost)
	doomed := []*store.Domain{}
	if d.Type != "alias" {
		doomed = append(doomed, d)
		if kids, err := s.Store.ListChildren(ctx, d.ID, "subdomain"); err == nil {
			doomed = append(doomed, kids...)
		}
	}
	if d.Type == "primary" {
		if n, _ := s.Store.CountDomains(ctx, o.ID, "addon"); n > 0 {
			writeProblem(w, 409, "conflict", "Conflict", "remove the addon domains first", nil)
			return
		}
	}
	gone := map[int64]bool{}
	for _, x := range doomed {
		gone[x.ID] = true
	}
	// PHP versions no longer used by any remaining domain lose their pool
	all, _ := s.Store.ListDomains(ctx, o.ID)
	still, used := map[string]bool{}, map[string]bool{}
	for _, x := range all {
		if x.PHPVersion == nil || *x.PHPVersion == "" {
			continue
		}
		used[*x.PHPVersion] = true
		if !gone[x.ID] {
			still[*x.PHPVersion] = true
		}
	}
	var drop []string
	for v := range used {
		if !still[v] {
			drop = append(drop, v)
		}
	}
	sort.Strings(drop)
	if s.dnsEnabled(ctx) { // DNS goes first: a name without a website is a smaller problem than one without DNS cleanup
		for _, z := range s.zonesUnder(ctx, d) {
			if err := s.Agent.Call(ctx, proto.ActDNSZoneRemove, p.actor(), proto.DNSZoneRemoveArgs{Owner: owner(o), Name: z.Name}, nil); err != nil {
				s.auditLog(r, p, "domain.delete", "domain", d.Name, "error", map[string]any{"error": err.Error()})
				s.fail(w, r, err, p.User.Role == "admin")
				return
			}
		}
		if d.Type == "subdomain" {
			s.removeSubdomainRecords(ctx, p, d, o)
		}
	}
	for i, x := range doomed {
		args := proto.DomainRemoveArgs{Owner: owner(o), Name: x.Name, RemoveCert: true}
		if i == len(doomed)-1 {
			args.RemovePoolsFor = drop
		}
		if err := s.Agent.Call(ctx, proto.ActDomainRemove, p.actor(), args, nil); err != nil {
			s.auditLog(r, p, "domain.delete", "domain", d.Name, "error", map[string]any{"error": err.Error()})
			s.fail(w, r, err, p.User.Role == "admin")
			return
		}
	}
	if err := s.Store.DeleteDomain(ctx, d.ID); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if d.Type == "alias" && d.ParentID != nil { // the parent's vhost must stop answering to the alias
		if parent, err := s.Store.GetDomain(ctx, *d.ParentID); err == nil {
			if err := s.syncDomain(ctx, p, parent, o, specOpts{}); err != nil {
				s.Log.Warn("parent resync after alias removal failed", "domain", parent.Name, "err", err)
			}
		}
	}
	s.auditLog(r, p, "domain.delete", "domain", d.Name, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---- redirects ----

func (rt *router) redirectList(w http.ResponseWriter, r *http.Request, p *principal) {
	d, _ := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	rs, err := rt.s.Store.ListRedirects(r.Context(), d.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if rs == nil {
		rs = []*store.Redirect{}
	}
	writeJSON(w, 200, map[string]any{"redirects": rs})
}

func (rt *router) redirectAdd(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	var req struct {
		Path     string `json:"path"`
		Target   string `json:"target"`
		Code     int    `json:"code"`
		KeepPath bool   `json:"keep_path"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if req.Path == "" {
		req.Path = "/"
	}
	if req.Code == 0 {
		req.Code = 301
	}
	if err := webspec.ValidateRedirect(proto.Redirect{Path: req.Path, Target: req.Target, Code: req.Code, KeepPath: req.KeepPath}); err != nil {
		s.fail(w, r, err, false)
		return
	}
	id, err := s.Store.AddRedirect(r.Context(), store.Redirect{DomainID: d.ID, SourcePath: req.Path, TargetURL: req.Target, Code: req.Code, KeepPath: req.KeepPath})
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncDomain(r.Context(), p, d, o, specOpts{}); err != nil {
		_ = s.Store.DeleteRedirect(r.Context(), d.ID, id)
		_ = s.syncDomain(r.Context(), p, d, o, specOpts{})
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "domain.redirect.add", "domain", d.Name, "success", map[string]any{"path": req.Path})
	writeJSON(w, 201, map[string]any{"id": id})
}

func (rt *router) redirectDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	rid, err := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	if err == nil {
		err = rt.s.Store.DeleteRedirect(r.Context(), d.ID, rid)
	}
	if err != nil {
		rt.s.fail(w, r, store.ErrNotFound, false)
		return
	}
	if err := rt.s.syncDomain(r.Context(), p, d, o, specOpts{}); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin") // DB is the desired state; POST /domains/{id}/sync retries
		return
	}
	rt.s.auditLog(r, p, "domain.redirect.delete", "domain", d.Name, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---- php settings ----

func (rt *router) phpSettingsGet(w http.ResponseWriter, r *http.Request, p *principal) {
	d, _ := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	m, err := rt.s.Store.GetPHPSettings(r.Context(), d.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	writeJSON(w, 200, map[string]any{"settings": m, "editable": webspec.PHPSettingKeys()})
}

func (rt *router) phpSettingsPut(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	var req struct {
		Settings map[string]string `json:"settings"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := webspec.ValidatePHPSettings(req.Settings); err != nil {
		s.fail(w, r, err, false)
		return
	}
	_, limits := s.phpPolicy(r.Context())
	if err := checkAgainst(req.Settings, limits); err != nil {
		s.fail(w, r, err, false)
		return
	}
	prev, _ := s.Store.GetPHPSettings(r.Context(), d.ID)
	if err := s.Store.SetPHPSettings(r.Context(), d.ID, req.Settings); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncDomain(r.Context(), p, d, o, specOpts{}); err != nil {
		_ = s.Store.SetPHPSettings(r.Context(), d.ID, prev)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "domain.php.update", "domain", d.Name, "success", nil)
	writeJSON(w, 200, map[string]any{"settings": req.Settings})
}

// ---- error pages ----

func (rt *router) errorPagesGet(w http.ResponseWriter, r *http.Request, p *principal) {
	d, _ := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	eps, err := rt.s.Store.ListErrorPages(r.Context(), d.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if eps == nil {
		eps = []store.ErrorPage{}
	}
	writeJSON(w, 200, map[string]any{"error_pages": eps})
}

func (rt *router) errorPagePut(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	var req store.ErrorPage
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	pth, err := webspec.ValidateRelDir("error page path", req.Path)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := webspec.ValidateSpec(&proto.DomainSpec{Name: d.Name, DocRoot: d.DocRoot, WWWMode: "none", ErrorPages: []proto.ErrorPage{{Code: req.Code, Path: pth}}}); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.Store.SetErrorPage(r.Context(), d.ID, req.Code, pth); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncDomain(r.Context(), p, d, o, specOpts{}); err != nil {
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	writeJSON(w, 200, map[string]any{"error_page": store.ErrorPage{Code: req.Code, Path: pth}})
}

func (rt *router) errorPageDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	code, err := strconv.Atoi(r.PathValue("code"))
	if err != nil {
		rt.s.fail(w, r, store.ErrNotFound, false)
		return
	}
	_ = rt.s.Store.DeleteErrorPage(r.Context(), d.ID, code)
	if err := rt.s.syncDomain(r.Context(), p, d, o, specOpts{}); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- protected directories ----

func (rt *router) protectedList(w http.ResponseWriter, r *http.Request, p *principal) {
	d, _ := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	pds, err := rt.s.Store.ListProtectedDirs(r.Context(), d.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if pds == nil {
		pds = []*store.ProtectedDir{}
	}
	writeJSON(w, 200, map[string]any{"protected_dirs": pds})
}

func (rt *router) protectedAdd(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	var req struct {
		Path  string `json:"path"`
		Realm string `json:"realm"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if req.Realm == "" {
		req.Realm = "Restricted"
	}
	pth, err := webspec.ValidateRelDir("protected path", strings.Trim(req.Path, "/"))
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := webspec.ValidateSpec(&proto.DomainSpec{Name: d.Name, DocRoot: d.DocRoot, WWWMode: "none", ProtectedDirs: []proto.ProtectedDir{{Path: pth, Realm: req.Realm}}}); err != nil {
		s.fail(w, r, err, false)
		return
	}
	id, err := s.Store.AddProtectedDir(r.Context(), d.ID, pth, req.Realm)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncDomain(r.Context(), p, d, o, specOpts{}); err != nil {
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "domain.protect.add", "domain", d.Name, "success", map[string]any{"path": pth})
	writeJSON(w, 201, map[string]any{"id": id})
}

func (rt *router) protectedDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	pid, err := strconv.ParseInt(r.PathValue("pid"), 10, 64)
	if err == nil {
		err = rt.s.Store.DeleteProtectedDir(r.Context(), d.ID, pid)
	}
	if err != nil {
		rt.s.fail(w, r, store.ErrNotFound, false)
		return
	}
	if err := rt.s.syncDomain(r.Context(), p, d, o, specOpts{}); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (rt *router) protectedUserAdd(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	pid, err := strconv.ParseInt(r.PathValue("pid"), 10, 64)
	if err != nil {
		s.fail(w, r, store.ErrNotFound, false)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if len(req.Username) < 1 || len(req.Username) > 32 || strings.ContainsAny(req.Username, ":\n\r \"") {
		s.fail(w, r, fmt.Errorf("%w: username must be 1-32 characters without spaces or colons", validate.ErrInvalid), false)
		return
	}
	if len(req.Password) < 8 || len(req.Password) > 72 { // bcrypt input limit
		s.fail(w, r, fmt.Errorf("%w: password must be 8-72 characters", validate.ErrInvalid), false)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), 10)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	spec := proto.DomainSpec{Name: d.Name, DocRoot: d.DocRoot, WWWMode: "none", ProtectedDirs: []proto.ProtectedDir{{Path: "x", Realm: "r", Users: []proto.HtUser{{Name: req.Username, Hash: string(hash)}}}}}
	if err := webspec.ValidateSpec(&spec); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.Store.AddProtectedUser(r.Context(), d.ID, pid, req.Username, string(hash)); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncDomain(r.Context(), p, d, o, specOpts{}); err != nil {
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "domain.protect.user", "domain", d.Name, "success", map[string]any{"user": req.Username})
	w.WriteHeader(http.StatusNoContent)
}

func (rt *router) protectedUserDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	pid, e1 := strconv.ParseInt(r.PathValue("pid"), 10, 64)
	uid, e2 := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	if e1 != nil || e2 != nil {
		rt.s.fail(w, r, store.ErrNotFound, false)
		return
	}
	if err := rt.s.Store.DeleteProtectedUser(r.Context(), d.ID, pid, uid); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if err := rt.s.syncDomain(r.Context(), p, d, o, specOpts{}); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
