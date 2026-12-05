package actions

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/agent/web"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
	"github.com/hostrix/hostrix/internal/webspec"
)

func (e *Env) webEnv() web.Env {
	return web.Env{HomeBase: e.Paths.HomeBase, VhostDir: e.Paths.VhostDir, CertDir: e.Paths.CertDir, HtpasswdDir: e.Paths.HtpasswdDir,
		LogDir: e.Paths.LogDir, AcmeWebroot: e.Paths.AcmeWebroot, WebUser: e.Plat.WebUser, PHPSock: e.Plat.PHPSock,
		ModSecurity: e.installedFile(guardPrograms[proto.ToolModSecurity])}
}

// authorizeOwner enforces, inside the agent too, that a plain user can only act on their own account.
func authorizeOwner(ctx context.Context, owner proto.Owner) error {
	if a := actorFrom(ctx); a.Role == "user" && a.Username != owner.Username {
		return perr(proto.CodeForbidden, "you may only manage your own account")
	}
	return nil
}

func (e *Env) requireOwner(ctx context.Context, o proto.Owner) error {
	if err := checkIdentity(o.Username, o.UID); err != nil {
		return err
	}
	if o.GID != o.UID {
		return fmt.Errorf("%w: gid must equal uid", validate.ErrInvalid)
	}
	if err := authorizeOwner(ctx, o); err != nil {
		return err
	}
	_, err := e.requireAccount(ctx, o.Username, o.UID)
	return err
}

var reOwnerHeader = regexp.MustCompile(`(?m)^# hostrix-owner: ([0-9]+)$`)
var reDomainHeader = regexp.MustCompile(`(?m)^# hostrix-domain: (\S+)$`)

// vhostOwner returns the uid recorded in an existing vhost (ok=false if the file does not exist).
func vhostOwner(path string) (int64, bool, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	m := reOwnerHeader.FindSubmatch(b)
	if m == nil {
		return 0, true, fmt.Errorf("%s is not a Hostrix-managed file", path)
	}
	uid, _ := strconv.ParseInt(string(m[1]), 10, 64)
	return uid, true, nil
}

func (e *Env) vhostPath(name string) string { return filepath.Join(e.Paths.VhostDir, name+".conf") }

func (e *Env) poolPath(version string, uid int64) string {
	return filepath.Join(e.Paths.Root, e.Plat.PHPPoolDir(version), fmt.Sprintf("hostrix-u%d.conf", uid))
}

// webGroupID resolves the web server's gid (needed for htpasswd files readable by nginx workers).
func (e *Env) webGroupID(ctx context.Context) (int, error) {
	res, err := e.Run.Run(ctx, cmd("getent", "group", e.Plat.WebUser))
	if err != nil {
		return 0, err
	}
	if res.Code != 0 {
		return 0, fmt.Errorf("web user group %q not found (is nginx installed?)", e.Plat.WebUser)
	}
	f := strings.Split(strings.TrimSpace(res.Stdout), ":")
	if len(f) < 3 {
		return 0, fmt.Errorf("unexpected getent output")
	}
	return strconv.Atoi(f[2])
}

// grantWebAccess gives the web server traverse access to the path down to docroot and read access
// to the docroot (POSIX ACLs; the home itself stays 0700 so other tenants cannot enter).
func (e *Env) grantWebAccess(ctx context.Context, owner proto.Owner, docroot string, recursive bool) error {
	home := filepath.Join(e.Paths.HomeBase, owner.Username)
	web := e.Plat.WebUser
	acl := func(args ...string) error {
		res, err := e.Run.Run(ctx, cmd("setfacl", args...))
		if err != nil {
			return err
		}
		if res.Code != 0 {
			return fmt.Errorf("setfacl failed (exit %d): %s", res.Code, strings.TrimSpace(res.Stderr))
		}
		return nil
	}
	dirs := []string{home}
	cur := home
	parts := strings.Split(docroot, "/")
	for _, p := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, p)
		dirs = append(dirs, cur)
	}
	for _, d := range dirs {
		if err := acl("-m", "u:"+web+":--x", d); err != nil {
			return err
		}
	}
	root := filepath.Join(home, docroot)
	if recursive {
		if err := acl("-R", "-m", "u:"+web+":rX", root); err != nil {
			return err
		}
		return acl("-R", "-d", "-m", "u:"+web+":rX", root)
	}
	if err := acl("-m", "u:"+web+":rX", root); err != nil {
		return err
	}
	return acl("-d", "-m", "u:"+web+":rX", root)
}

func (e *Env) testNginx(ctx context.Context) error {
	res, err := e.Run.Run(ctx, cmd("nginx", "-t"))
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("nginx rejected the configuration: %s", strings.TrimSpace(res.Stderr))
	}
	return nil
}

func (e *Env) testPHP(ctx context.Context, version string) error {
	res, err := e.Run.Run(ctx, cmd(e.Plat.PHPBin(version), "-t"))
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("php-fpm %s rejected the configuration: %s", version, strings.TrimSpace(res.Stderr))
	}
	return nil
}

func (e *Env) reload(ctx context.Context, unit string) error {
	_, err := e.run(ctx, "systemctl", "reload-or-restart", unit)
	return err
}

func nginxUnit(e *Env) string { u, _ := e.Plat.Unit("nginx"); return u }

// domainApply makes the world match the spec: PHP pool, htpasswd files, vhost, ACLs; validated
// with nginx -t / php-fpm -t, atomically swapped in and rolled back on any failure.
func domainApply(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var s proto.DomainSpec
	if err := decode(raw, &s); err != nil {
		return nil, err
	}
	if err := web.ValidateSpec(&s); err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, s.Owner); err != nil {
		return nil, err
	}
	if s.PHPVersion != "" && !contains(e.Plat.PHPVersions(e.Paths.Root), s.PHPVersion) {
		return nil, fmt.Errorf("%w: PHP %s is not installed", validate.ErrInvalid, s.PHPVersion)
	}
	defer e.Locks.Lock("web")()

	owner, found, err := vhostOwner(e.vhostPath(s.Name))
	if err != nil {
		return nil, err
	}
	if found && owner != s.Owner.UID {
		return nil, perr(proto.CodeConflict, "domain %s is already served for another account", s.Name)
	}

	wenv := e.webEnv()
	home := filepath.Join(e.Paths.HomeBase, s.Owner.Username)
	docroot := filepath.Join(home, s.DocRoot)
	tx := &txn.Tx{}
	fail := func(err error) (any, error) {
		rbErr := tx.Rollback()
		if rbErr != nil {
			return nil, fmt.Errorf("%w (rollback also failed: %w)", err, rbErr)
		}
		return nil, err
	}

	// 1. document root: create if needed, refuse if it resolves outside the home (symlink escape)
	created := false
	if _, err := os.Stat(docroot); os.IsNotExist(err) {
		created = true
		if err := e.mkdirOwned(home, s.DocRoot, 0o755, int(s.Owner.UID), int(s.Owner.GID), false); err != nil {
			return nil, err
		}
	}
	if !insideHome(home, docroot) {
		return nil, fmt.Errorf("%w: docroot must stay inside the home directory", validate.ErrInvalid)
	}
	var warnings []string
	if created && s.PreviewPage {
		if err := e.writePreview(home, &s); err != nil { // cosmetic: never a reason to refuse the domain
			warnings = append(warnings, "preview page could not be written: "+err.Error())
		}
	}
	if !s.Suspended {
		if err := e.grantWebAccess(ctx, s.Owner, s.DocRoot, created); err != nil {
			return nil, err
		}
	}

	// 2. PHP pool
	touched := map[string]bool{}
	if s.PHPVersion != "" {
		pool, err := web.RenderPool(wenv, s.Owner, s.PHPVersion, s.PoolMaxChildren)
		if err != nil {
			return nil, err
		}
		if err := txn.WriteFileTx(tx, e.poolPath(s.PHPVersion, s.Owner.UID), []byte(pool), 0o644); err != nil {
			return fail(err)
		}
		touched[s.PHPVersion] = true
	}
	for _, v := range s.DropPools {
		if v == s.PHPVersion {
			continue
		}
		if err := txn.RemoveFileTx(tx, e.poolPath(v, s.Owner.UID)); err != nil {
			return fail(err)
		}
		touched[v] = true
	}

	// 3. htpasswd files
	if len(s.ProtectedDirs) > 0 {
		gid, err := e.webGroupID(ctx)
		if err != nil {
			return fail(err)
		}
		dir := filepath.Join(e.Paths.HtpasswdDir, s.Name)
		if err := ensureDir(dir, 0o750); err != nil {
			return fail(err)
		}
		_ = os.Chown(dir, 0, gid)
		dirs := append([]proto.ProtectedDir{}, s.ProtectedDirs...)
		sort.Slice(dirs, func(i, j int) bool { return dirs[i].Path < dirs[j].Path })
		for i, d := range dirs {
			p := wenv.HtpasswdPath(s.Name, i)
			if err := txn.WriteFileTx(tx, p, []byte(web.Htpasswd(d.Users)), 0o640); err != nil {
				return fail(err)
			}
			_ = os.Chown(p, 0, gid)
		}
	}

	// 4. SSL files must exist before nginx -t
	if s.SSL {
		for _, p := range []string{wenv.CertPath(s.Name), wenv.KeyPath(s.Name)} {
			if _, err := os.Stat(p); err != nil {
				return fail(fmt.Errorf("%w: certificate files for %s are missing", validate.ErrInvalid, s.Name))
			}
		}
	}

	// 5. vhost
	conf, err := web.RenderVhost(wenv, &s)
	if err != nil {
		return fail(err)
	}
	if err := ensureDir(e.Paths.LogDir, 0o755); err != nil {
		return fail(err)
	}
	if err := ensureDir(e.Paths.VhostDir, 0o755); err != nil {
		return fail(err)
	}
	if err := txn.WriteFileTx(tx, e.vhostPath(s.Name), []byte(conf), 0o644); err != nil {
		return fail(err)
	}

	// 6. validate everything before touching running services
	for v := range touched {
		if _, err := os.Stat(filepath.Join(e.Paths.Root, e.Plat.PHPPoolDir(v))); err == nil {
			if err := e.testPHP(ctx, v); err != nil {
				return fail(err)
			}
		}
	}
	if err := e.testNginx(ctx); err != nil {
		return fail(err)
	}

	// 7. reload; if a reload fails, restore the old files and reload again
	revert := func(err error) (any, error) {
		_, ferr := fail(err)
		for v := range touched {
			_ = e.reload(ctx, e.Plat.PHPService(v))
		}
		_ = e.reload(ctx, nginxUnit(e))
		return nil, ferr
	}
	for v := range touched {
		if err := e.reload(ctx, e.Plat.PHPService(v)); err != nil {
			return revert(err)
		}
	}
	if err := e.reload(ctx, nginxUnit(e)); err != nil {
		return revert(err)
	}

	// 8. stale htpasswd files (removed protected dirs)
	if len(s.ProtectedDirs) == 0 {
		_ = os.RemoveAll(filepath.Join(e.Paths.HtpasswdDir, s.Name))
	} else {
		entries, _ := os.ReadDir(filepath.Join(e.Paths.HtpasswdDir, s.Name))
		for i := len(s.ProtectedDirs); i < len(entries); i++ {
			_ = os.Remove(wenv.HtpasswdPath(s.Name, i))
		}
	}
	return proto.ActionResult{Warnings: warnings}, nil
}

// writePreview puts the placeholder page into a new document root. The path is resolved inside the
// home (the tenant owns it and could swap in a symlink) and an existing file is never touched.
func (e *Env) writePreview(home string, s *proto.DomainSpec) (err error) {
	page, err := web.RenderPreview(s.Name)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	name := path.Join(s.DocRoot, "index.html")
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, f.Close())
		if err != nil {
			_ = root.Remove(name) // no half-written page
		}
	}()
	if _, err := f.WriteString(page); err != nil {
		return err
	}
	// 0640: the web server reads through its ACL; an upload over this page keeps the mode
	if err := f.Chmod(0o640); err != nil { // the agent's umask would leave 0600
		return err
	}
	return e.FChown(f, int(s.Owner.UID), int(s.Owner.GID))
}

// insideHome reports whether p, after resolving every symlink, lies inside home (also resolved).
func insideHome(home, p string) bool {
	rh, err := filepath.EvalSymlinks(home)
	if err != nil {
		return false
	}
	rp, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false
	}
	return rp == rh || strings.HasPrefix(rp, rh+string(filepath.Separator))
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// domainRemove deletes the vhost (and optionally certificate and pool).
func domainRemove(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DomainRemoveArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if _, err := validate.Domain(a.Name); err != nil {
		return nil, err
	}
	for _, v := range a.RemovePoolsFor {
		if !webspec.ValidPHPVersion(v) {
			return nil, fmt.Errorf("%w: invalid php version", validate.ErrInvalid)
		}
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	defer e.Locks.Lock("web")()
	owner, found, err := vhostOwner(e.vhostPath(a.Name))
	if err != nil {
		return nil, err
	}
	if found && owner != a.Owner.UID {
		return nil, perr(proto.CodeForbidden, "domain %s belongs to another account", a.Name)
	}
	tx := &txn.Tx{}
	if err := txn.RemoveFileTx(tx, e.vhostPath(a.Name)); err != nil {
		return nil, err
	}
	touched := map[string]bool{}
	for _, v := range a.RemovePoolsFor {
		if err := txn.RemoveFileTx(tx, e.poolPath(v, a.Owner.UID)); err != nil {
			_ = tx.Rollback()
			return nil, err
		}
		touched[v] = true
	}
	if err := e.testNginx(ctx); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	for v := range touched {
		if err := e.reload(ctx, e.Plat.PHPService(v)); err != nil {
			_ = tx.Rollback()
			return nil, err
		}
	}
	if err := e.reload(ctx, nginxUnit(e)); err != nil {
		_ = tx.Rollback()
		_ = e.reload(ctx, nginxUnit(e))
		return nil, err
	}
	_ = os.RemoveAll(filepath.Join(e.Paths.HtpasswdDir, a.Name))
	if a.RemoveCert {
		_ = os.RemoveAll(filepath.Join(e.Paths.CertDir, a.Name))
	}
	return proto.ActionResult{}, nil
}

// removeAccountWeb deletes every vhost and pool owned by uid (used by account.delete).
func (e *Env) removeAccountWeb(ctx context.Context, uid int64) []string {
	var warnings []string
	defer e.Locks.Lock("web")()
	files, _ := filepath.Glob(filepath.Join(e.Paths.VhostDir, "*.conf"))
	changed := false
	for _, f := range files {
		if o, ok, err := vhostOwner(f); err == nil && ok && o == uid {
			if b, err := os.ReadFile(f); err == nil {
				if m := reDomainHeader.FindSubmatch(b); m != nil {
					name := string(m[1])
					_ = os.RemoveAll(filepath.Join(e.Paths.HtpasswdDir, name)) //nolint:gosec // G703: the name comes from a header Hostrix wrote into its own vhost file
					_ = os.RemoveAll(filepath.Join(e.Paths.CertDir, name)) //nolint:gosec // G703: the name comes from a header Hostrix wrote into its own vhost file
				}
			}
			if err := os.Remove(f); err == nil {
				changed = true
			}
		}
	}
	for _, v := range e.Plat.PHPVersions(e.Paths.Root) {
		p := e.poolPath(v, uid)
		if err := os.Remove(p); err == nil {
			if rerr := e.reload(ctx, e.Plat.PHPService(v)); rerr != nil {
				warnings = append(warnings, "php reload failed: "+rerr.Error())
			}
		}
	}
	if changed {
		if err := e.testNginx(ctx); err != nil {
			warnings = append(warnings, err.Error())
		} else if err := e.reload(ctx, nginxUnit(e)); err != nil {
			warnings = append(warnings, "nginx reload failed: "+err.Error())
		}
	}
	return warnings
}

// ---- certificates ----

func parseChain(certPEM string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(certPEM)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%w: unexpected PEM block %q in certificate", validate.ErrInvalid, blk.Type)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: unparseable certificate", validate.ErrInvalid)
		}
		out = append(out, c)
		if len(out) > 10 {
			return nil, fmt.Errorf("%w: certificate chain too long", validate.ErrInvalid)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no certificate found", validate.ErrInvalid)
	}
	return out, nil
}

func certInstall(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.CertInstallArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if _, err := validate.Domain(a.Name); err != nil {
		return nil, err
	}
	if len(a.CertPEM) > 64<<10 || len(a.KeyPEM) > 16<<10 {
		return nil, fmt.Errorf("%w: certificate or key too large", validate.ErrInvalid)
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	chain, err := parseChain(a.CertPEM)
	if err != nil {
		return nil, err
	}
	if _, err := tls.X509KeyPair([]byte(a.CertPEM), []byte(a.KeyPEM)); err != nil {
		return nil, fmt.Errorf("%w: private key does not match the certificate", validate.ErrInvalid)
	}
	leaf := chain[0]
	if err := leaf.VerifyHostname(a.Name); err != nil {
		return nil, fmt.Errorf("%w: certificate is not valid for %s", validate.ErrInvalid, a.Name)
	}
	if time.Now().After(leaf.NotAfter) {
		return nil, fmt.Errorf("%w: certificate has expired", validate.ErrInvalid)
	}
	defer e.Locks.Lock("web")()
	if owner, found, err := vhostOwner(e.vhostPath(a.Name)); err != nil {
		return nil, err
	} else if found && owner != a.Owner.UID {
		return nil, perr(proto.CodeForbidden, "domain %s belongs to another account", a.Name)
	}
	dir := filepath.Join(e.Paths.CertDir, a.Name)
	if err := ensureDir(dir, 0o750); err != nil {
		return nil, err
	}
	tx := &txn.Tx{}
	if err := txn.WriteFileTx(tx, filepath.Join(dir, "fullchain.pem"), []byte(a.CertPEM), 0o644); err != nil {
		return nil, err
	}
	if err := txn.WriteFileTx(tx, filepath.Join(dir, "privkey.pem"), []byte(a.KeyPEM), 0o600); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if _, found, _ := vhostOwner(e.vhostPath(a.Name)); found { // a live vhost may already use these paths
		if err := e.testNginx(ctx); err != nil {
			_ = tx.Rollback()
			return nil, err
		}
		if err := e.reload(ctx, nginxUnit(e)); err != nil {
			_ = tx.Rollback()
			_ = e.reload(ctx, nginxUnit(e))
			return nil, err
		}
	}
	return proto.ActionResult{}, nil
}

func certRemove(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.CertRemoveArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if _, err := validate.Domain(a.Name); err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	defer e.Locks.Lock("web")()
	if b, err := os.ReadFile(e.vhostPath(a.Name)); err == nil {
		if bytes.Contains(b, []byte(filepath.Join(e.Paths.CertDir, a.Name))) {
			return nil, perr(proto.CodeConflict, "certificate is still referenced by the vhost; re-apply the domain without SSL first")
		}
		if o, _, _ := vhostOwner(e.vhostPath(a.Name)); o != a.Owner.UID {
			return nil, perr(proto.CodeForbidden, "domain %s belongs to another account", a.Name)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.RemoveAll(filepath.Join(e.Paths.CertDir, a.Name)); err != nil {
		return nil, err
	}
	return proto.ActionResult{}, nil
}

func phpVersions(ctx context.Context, e *Env, _ json.RawMessage) (any, error) {
	// a version the panel is still installing (or failed to set up) is not ready for domains
	vs := slices.DeleteFunc(e.Plat.PHPVersions(e.Paths.Root), func(v string) bool {
		_, err := os.Stat(installStatePath(e.Paths.PHPStateDir, v))
		return err == nil
	})
	res := proto.PHPVersionsResult{Versions: vs}
	if len(vs) > 0 {
		res.Default = vs[0]
	}
	if res.Versions == nil {
		res.Versions = []string{}
	}
	return res, nil
}

func fixPerms(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.FixPermsArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if _, err := web.ValidateRelDir("docroot", a.DocRoot); err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	defer e.Locks.Lock("web")()
	root := filepath.Join(e.Paths.HomeBase, a.Owner.Username, a.DocRoot)
	if !insideHome(e.home(a.Owner.Username), root) {
		return nil, fmt.Errorf("%w: docroot must stay inside the home directory", validate.ErrInvalid)
	}
	return proto.ActionResult{}, e.grantWebAccess(ctx, a.Owner, a.DocRoot, true)
}

// ensureDir creates dir and then sets the mode explicitly: the agent runs with UMask=0077, which
// would otherwise silently turn a 0750/0755 directory into 0700 (and lock the web server out).
func ensureDir(dir string, mode os.FileMode) error {
	if err := os.MkdirAll(dir, mode); err != nil {
		return err
	}
	return os.Chmod(dir, mode)
}
