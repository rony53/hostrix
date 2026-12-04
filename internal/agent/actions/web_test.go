package actions

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/proto"
)

type webT struct {
	*Env
	f    *fakeRunner
	root string
}

func newWebEnv(t *testing.T) *webT {
	t.Helper()
	e, f := testEnv(t)
	root := t.TempDir()
	e.Paths.VhostDir = filepath.Join(root, "nginx/hostrix.d")
	e.Paths.CertDir = filepath.Join(root, "certs")
	e.Paths.HtpasswdDir = filepath.Join(root, "htpasswd")
	e.Paths.LogDir = filepath.Join(root, "logs")
	e.Paths.AcmeWebroot = filepath.Join(root, "acme")
	e.Paths.Root = root
	e.Plat.WebUser = "www-data"
	e.Plat.ID = "ubuntu"
	if err := os.MkdirAll(filepath.Join(root, "etc/php/8.3/fpm/pool.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "etc/php/8.3/fpm/php-fpm.conf"), []byte("x"), 0o644)
	f.users["www-data"] = &pwEntry{Name: "www-data", UID: 33, GID: 33, Home: "/var/www"}
	return &webT{Env: e, f: f, root: root}
}

func (w *webT) addAccount(name string, uid int64) {
	w.f.users[name] = &pwEntry{Name: name, UID: uid, GID: uid, Home: w.home(name)}
	_ = os.MkdirAll(w.home(name), 0o700)
}

func (w *webT) apply(t *testing.T, actor proto.Actor, s proto.DomainSpec) (any, error) {
	t.Helper()
	ctx := context.WithValue(context.Background(), actorKey{}, actor)
	return domainApply(ctx, w.Env, raw(t, s))
}

var admin = proto.Actor{UserID: 1, Username: "boss", Role: "admin"}

func spec(name string, uid int64, user string) proto.DomainSpec {
	return proto.DomainSpec{Owner: proto.Owner{Username: user, UID: uid, GID: uid}, Name: name, IncludeWWW: true, DocRoot: "public_html",
		PHPVersion: "8.3", PoolMaxChildren: 5, WWWMode: "none"}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDomainApplyHappyPath(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	if _, err := w.apply(t, admin, spec("example.com", 10000, "alice")); err != nil {
		t.Fatal(err)
	}
	vhost := read(t, filepath.Join(w.Paths.VhostDir, "example.com.conf"))
	if !strings.Contains(vhost, "# hostrix-owner: 10000") || !strings.Contains(vhost, "root "+filepath.Join(w.Paths.HomeBase, "alice/public_html")) {
		t.Errorf("vhost wrong:\n%s", vhost)
	}
	pool := read(t, filepath.Join(w.root, "etc/php/8.3/fpm/pool.d/hostrix-u10000.conf"))
	if !strings.Contains(pool, "user = alice") {
		t.Errorf("pool wrong:\n%s", pool)
	}
	if st, err := os.Stat(filepath.Join(w.Paths.HomeBase, "alice/public_html")); err != nil || !st.IsDir() {
		t.Error("docroot not created")
	}
	// order: ACL, PHP test, nginx test, then reloads (never reload before validation)
	idx := func(prefix string) int {
		for i, c := range w.f.calls {
			if strings.HasPrefix(c, prefix) {
				return i
			}
		}
		return -1
	}
	if idx("setfacl") < 0 || idx("php-fpm8.3 -t") < 0 || idx("nginx -t") < 0 {
		t.Fatalf("missing validation commands: %v", w.f.calls)
	}
	if idx("php-fpm8.3 -t") >= idx("systemctl reload-or-restart php8.3-fpm.service") || idx("nginx -t") >= idx("systemctl reload-or-restart nginx.service") {
		t.Errorf("reload happened before validation: %v", w.f.calls)
	}
	if w.f.called("setfacl -m u:www-data:--x "+w.home("alice")) != 1 {
		t.Errorf("home traverse ACL missing: %v", w.f.calls)
	}
	// idempotent re-apply
	if _, err := w.apply(t, admin, spec("example.com", 10000, "alice")); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(w.Paths.VhostDir, "example.com.conf")) != vhost {
		t.Error("re-apply changed the file")
	}
}

func TestDomainApplyRollsBackWhenNginxRejects(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	if _, err := w.apply(t, admin, spec("example.com", 10000, "alice")); err != nil {
		t.Fatal(err)
	}
	good := read(t, filepath.Join(w.Paths.VhostDir, "example.com.conf"))
	reloadsBefore := w.f.called("systemctl reload-or-restart")

	s := spec("example.com", 10000, "alice")
	s.Redirects = []proto.Redirect{{Path: "/", Target: "https://other.example.net", Code: 302}}
	w.f.failOn = "nginx -t"
	if _, err := w.apply(t, admin, s); err == nil {
		t.Fatal("expected failure")
	}
	if read(t, filepath.Join(w.Paths.VhostDir, "example.com.conf")) != good {
		t.Error("previous vhost must be restored")
	}
	if w.f.called("systemctl reload-or-restart") != reloadsBefore {
		t.Error("services must not be reloaded when validation fails")
	}

	// a brand-new domain that fails leaves no files behind
	if _, err := w.apply(t, admin, spec("new.example.com", 10000, "alice")); err == nil {
		t.Fatal("expected failure")
	}
	if _, err := os.Stat(filepath.Join(w.Paths.VhostDir, "new.example.com.conf")); !os.IsNotExist(err) {
		t.Error("failed new vhost must be removed")
	}
	left, _ := filepath.Glob(filepath.Join(w.Paths.VhostDir, ".hostrix-*"))
	if len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}

func TestDomainApplyReloadFailureReverts(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	w.f.failOn = "systemctl reload-or-restart nginx.service"
	if _, err := w.apply(t, admin, spec("example.com", 10000, "alice")); err == nil {
		t.Fatal("expected failure")
	}
	if _, err := os.Stat(filepath.Join(w.Paths.VhostDir, "example.com.conf")); !os.IsNotExist(err) {
		t.Error("vhost must be rolled back after reload failure")
	}
	if w.f.called("systemctl reload-or-restart nginx.service") < 2 {
		t.Error("nginx must be reloaded again after the revert")
	}
}

func TestDomainApplyOwnershipRules(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	w.addAccount("bobby", 10001)
	if _, err := w.apply(t, admin, spec("example.com", 10000, "alice")); err != nil {
		t.Fatal(err)
	}
	// another account cannot take over an existing vhost name
	if _, err := w.apply(t, admin, spec("example.com", 10001, "bobby")); err == nil {
		t.Error("vhost takeover accepted")
	}
	// a plain user acting as someone else is refused inside the agent
	user := proto.Actor{UserID: 5, Username: "bobby", Role: "user"}
	if _, err := w.apply(t, user, spec("mine.com", 10000, "alice")); err == nil {
		t.Error("user could apply a domain for another account")
	}
	if _, err := w.apply(t, user, spec("mine.com", 10001, "bobby")); err != nil {
		t.Errorf("user applying own domain: %v", err)
	}
	// unmanaged file with the same name is never overwritten
	_ = os.WriteFile(filepath.Join(w.Paths.VhostDir, "manual.com.conf"), []byte("server { }"), 0o644)
	if _, err := w.apply(t, admin, spec("manual.com", 10000, "alice")); err == nil {
		t.Error("unmanaged vhost overwritten")
	}
	if read(t, filepath.Join(w.Paths.VhostDir, "manual.com.conf")) != "server { }" {
		t.Error("unmanaged file modified")
	}
	// unknown account / PHP version
	if _, err := w.apply(t, admin, spec("ghost.com", 10009, "ghost")); err == nil {
		t.Error("nonexistent account accepted")
	}
	s := spec("php.com", 10000, "alice")
	s.PHPVersion = "5.6"
	if _, err := w.apply(t, admin, s); err == nil {
		t.Error("uninstalled PHP version accepted")
	}
}

func TestDomainApplyDocrootSymlinkEscape(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	outside := t.TempDir()
	_ = os.Symlink(outside, filepath.Join(w.home("alice"), "escape"))
	s := spec("example.com", 10000, "alice")
	s.DocRoot = "escape"
	if _, err := w.apply(t, admin, s); err == nil {
		t.Fatal("docroot symlinking outside the home accepted")
	}
	if _, err := os.Stat(filepath.Join(w.Paths.VhostDir, "example.com.conf")); !os.IsNotExist(err) {
		t.Error("vhost written for escaping docroot")
	}
	// nested symlinked directory component
	_ = os.MkdirAll(filepath.Join(w.home("alice"), "real"), 0o755)
	_ = os.Symlink(outside, filepath.Join(w.home("alice"), "real/link"))
	s.DocRoot = "real/link/site"
	_ = os.MkdirAll(filepath.Join(outside, "site"), 0o755)
	if _, err := w.apply(t, admin, s); err == nil {
		t.Error("nested symlink escape accepted")
	}
}

func TestProtectedDirsWriteHtpasswd(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	hash := "$2a$10$" + strings.Repeat("b", 53)
	s := spec("example.com", 10000, "alice")
	s.ProtectedDirs = []proto.ProtectedDir{{Path: "admin", Realm: "Staff", Users: []proto.HtUser{{Name: "bob", Hash: hash}, {Name: "amy", Hash: hash}}}}
	if _, err := w.apply(t, admin, s); err != nil {
		t.Fatal(err)
	}
	ht := read(t, filepath.Join(w.Paths.HtpasswdDir, "example.com/0.htpasswd"))
	if ht != "amy:"+hash+"\nbob:"+hash+"\n" {
		t.Errorf("htpasswd: %q", ht)
	}
	if st, _ := os.Stat(filepath.Join(w.Paths.HtpasswdDir, "example.com/0.htpasswd")); st.Mode().Perm() != 0o640 {
		t.Errorf("htpasswd mode %o", st.Mode().Perm())
	}
	s.ProtectedDirs = nil
	if _, err := w.apply(t, admin, s); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(w.Paths.HtpasswdDir, "example.com")); !os.IsNotExist(err) {
		t.Error("stale htpasswd directory must be removed")
	}
}

func mkCert(t *testing.T, name string, notAfter time.Time) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: notAfter, DNSNames: []string{name, "www." + name}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
}

func TestCertInstallValidation(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	owner := proto.Owner{Username: "alice", UID: 10000, GID: 10000}
	ctx := context.WithValue(context.Background(), actorKey{}, admin)
	cert, key := mkCert(t, "example.com", time.Now().Add(24*time.Hour))
	otherCert, otherKey := mkCert(t, "other.com", time.Now().Add(24*time.Hour))
	expired, expiredKey := mkCert(t, "example.com", time.Now().Add(-time.Hour))

	bad := map[string]proto.CertInstallArgs{
		"mismatched key":  {Owner: owner, Name: "example.com", CertPEM: cert, KeyPEM: otherKey},
		"wrong hostname":  {Owner: owner, Name: "example.com", CertPEM: otherCert, KeyPEM: otherKey},
		"expired":         {Owner: owner, Name: "example.com", CertPEM: expired, KeyPEM: expiredKey},
		"garbage":         {Owner: owner, Name: "example.com", CertPEM: "nope", KeyPEM: "nope"},
		"bad domain":      {Owner: owner, Name: "../../etc", CertPEM: cert, KeyPEM: key},
		"unknown account": {Owner: proto.Owner{Username: "ghost", UID: 10050, GID: 10050}, Name: "example.com", CertPEM: cert, KeyPEM: key},
		"non-cert pem":    {Owner: owner, Name: "example.com", CertPEM: key, KeyPEM: key},
	}
	for name, a := range bad {
		if _, err := certInstall(ctx, w.Env, raw(t, a)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := os.Stat(filepath.Join(w.Paths.CertDir, "example.com")); err == nil {
		if entries, _ := os.ReadDir(filepath.Join(w.Paths.CertDir, "example.com")); len(entries) > 0 {
			t.Error("rejected certificates left files behind")
		}
	}
	if _, err := certInstall(ctx, w.Env, raw(t, proto.CertInstallArgs{Owner: owner, Name: "example.com", CertPEM: cert, KeyPEM: key})); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(w.Paths.CertDir, "example.com/privkey.pem")); st.Mode().Perm() != 0o600 {
		t.Errorf("private key mode %o", st.Mode().Perm())
	}
	// SSL vhost works once the files exist; certificate in use cannot be removed
	s := spec("example.com", 10000, "alice")
	s.SSL, s.ForceHTTPS = true, true
	if _, err := w.apply(t, admin, s); err != nil {
		t.Fatal(err)
	}
	if _, err := certRemove(ctx, w.Env, raw(t, proto.CertRemoveArgs{Owner: owner, Name: "example.com"})); err == nil {
		t.Error("removing a certificate still referenced by the vhost must fail")
	}
	s.SSL, s.ForceHTTPS = false, false
	_, _ = w.apply(t, admin, s)
	if _, err := certRemove(ctx, w.Env, raw(t, proto.CertRemoveArgs{Owner: owner, Name: "example.com"})); err != nil {
		t.Errorf("remove after SSL off: %v", err)
	}
	// vhost with ssl=true but no files is refused before nginx sees it
	s.SSL = true
	if _, err := w.apply(t, admin, s); err == nil {
		t.Error("ssl without certificate files accepted")
	}
}

func TestDomainRemoveAndAccountCleanup(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	w.addAccount("bobby", 10001)
	for _, d := range []string{"a1.com", "a2.com"} {
		if _, err := w.apply(t, admin, spec(d, 10000, "alice")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.apply(t, admin, spec("b1.com", 10001, "bobby")); err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), actorKey{}, admin)
	// bobby may not remove alice's domain
	if _, err := domainRemove(ctx, w.Env, raw(t, proto.DomainRemoveArgs{Owner: proto.Owner{Username: "bobby", UID: 10001, GID: 10001}, Name: "a1.com"})); err == nil {
		t.Error("removing another account's vhost accepted")
	}
	if _, err := domainRemove(ctx, w.Env, raw(t, proto.DomainRemoveArgs{Owner: proto.Owner{Username: "alice", UID: 10000, GID: 10000}, Name: "a1.com"})); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(w.Paths.VhostDir, "a1.com.conf")); !os.IsNotExist(err) {
		t.Error("vhost not removed")
	}
	// deleting alice removes her remaining vhost and her pool, never bobby's
	if _, err := accountDelete(ctx, w.Env, raw(t, proto.AccountDeleteArgs{Username: "alice", UID: 10000})); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(w.Paths.VhostDir, "a2.com.conf")); !os.IsNotExist(err) {
		t.Error("alice's vhost survived account deletion")
	}
	if _, err := os.Stat(filepath.Join(w.root, "etc/php/8.3/fpm/pool.d/hostrix-u10000.conf")); !os.IsNotExist(err) {
		t.Error("alice's pool survived account deletion")
	}
	if _, err := os.Stat(filepath.Join(w.Paths.VhostDir, "b1.com.conf")); err != nil {
		t.Error("bobby's vhost must be untouched")
	}
	if _, err := os.Stat(filepath.Join(w.root, "etc/php/8.3/fpm/pool.d/hostrix-u10001.conf")); err != nil {
		t.Error("bobby's pool must be untouched")
	}
}

func TestPHPVersionsAction(t *testing.T) {
	w := newWebEnv(t)
	_ = os.MkdirAll(filepath.Join(w.root, "etc/php/8.4/fpm"), 0o755)
	_ = os.WriteFile(filepath.Join(w.root, "etc/php/8.4/fpm/php-fpm.conf"), []byte("x"), 0o644)
	out, err := phpVersions(context.Background(), w.Env, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := out.(proto.PHPVersionsResult)
	if len(r.Versions) != 2 || r.Versions[0] != "8.4" || r.Default != "8.4" {
		t.Errorf("%+v", r)
	}
}

// ---- fs.exec ----

func fakeHelper(t *testing.T, calls *atomic.Int32, respond func(in proto.HelperIn) proto.HelperOut) HelperFunc {
	return func(ctx context.Context, uid, gid uint32, in []byte, timeout time.Duration) ([]byte, string, error) {
		calls.Add(1)
		var hin proto.HelperIn
		if err := json.Unmarshal(in, &hin); err != nil {
			t.Fatal(err)
		}
		if uid != 10000 || gid != 10000 {
			t.Errorf("helper must run as the tenant: uid=%d gid=%d", uid, gid)
		}
		b, _ := json.Marshal(respond(hin))
		return b, "", nil
	}
}

func TestFSExec(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	w.addAccount("bobby", 10001)
	var calls atomic.Int32
	w.Helper = fakeHelper(t, &calls, func(in proto.HelperIn) proto.HelperOut {
		if in.Home != w.home("alice") {
			t.Errorf("helper home %q", in.Home)
		}
		if in.Req.Op == "stat" {
			return proto.HelperOut{OK: false, Code: "not_found", Message: "no such file or directory"}
		}
		return proto.HelperOut{OK: true, Resp: &proto.FSResponse{Count: 7}}
	})
	run := func(actor proto.Actor, a proto.FSArgs) (any, error) {
		return fsExec(context.WithValue(context.Background(), actorKey{}, actor), w.Env, raw(t, a))
	}
	alice := proto.Actor{UserID: 2, Username: "alice", Role: "user"}
	res, err := run(alice, proto.FSArgs{Username: "alice", UID: 10000, Req: proto.FSRequest{Op: "list", Path: "."}})
	if err != nil || res.(*proto.FSResponse).Count != 7 {
		t.Fatalf("list: %v %+v", err, res)
	}
	// helper error codes map to agent error codes
	_, err = run(alice, proto.FSArgs{Username: "alice", UID: 10000, Req: proto.FSRequest{Op: "stat", Path: "x"}})
	if pe := new(proto.Error); !errors.As(err, &pe) || pe.Code != proto.CodeNotFound {
		t.Errorf("not_found mapping: %v", err)
	}
	// a user may not act on another account; admins may
	if _, err := run(proto.Actor{Username: "bobby", Role: "user"}, proto.FSArgs{Username: "alice", UID: 10000, Req: proto.FSRequest{Op: "list"}}); err == nil {
		t.Error("cross-account file access by a user accepted")
	}
	before := calls.Load()
	if _, err := run(admin, proto.FSArgs{Username: "alice", UID: 10000, Req: proto.FSRequest{Op: "list"}}); err != nil {
		t.Errorf("admin: %v", err)
	}
	if calls.Load() != before+1 {
		t.Error("admin call did not reach the helper")
	}
	// unknown op, oversize chunk, wrong uid, system user: refused before the helper runs
	before = calls.Load()
	for name, a := range map[string]proto.FSArgs{
		"unknown op":   {Username: "alice", UID: 10000, Req: proto.FSRequest{Op: "exec"}},
		"big chunk":    {Username: "alice", UID: 10000, Req: proto.FSRequest{Op: "put", Data: make([]byte, proto.MaxChunk+1)}},
		"uid mismatch": {Username: "alice", UID: 10001, Req: proto.FSRequest{Op: "list"}},
		"root":         {Username: "root", UID: 0, Req: proto.FSRequest{Op: "list"}},
	} {
		if _, err := run(admin, a); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if calls.Load() != before {
		t.Error("helper invoked for refused requests")
	}
}

func TestFSExecConcurrencyLimit(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	block, started := make(chan struct{}), make(chan struct{}, 8)
	w.Helper = func(ctx context.Context, uid, gid uint32, in []byte, timeout time.Duration) ([]byte, string, error) {
		started <- struct{}{}
		<-block
		b, _ := json.Marshal(proto.HelperOut{OK: true})
		return b, "", nil
	}
	done := make(chan error, 8)
	call := func() {
		_, err := fsExec(context.WithValue(context.Background(), actorKey{}, admin), w.Env, raw(t, proto.FSArgs{Username: "alice", UID: 10000, Req: proto.FSRequest{Op: "list"}}))
		done <- err
	}
	for i := 0; i < fsMaxConcurrent; i++ {
		go call()
		<-started
	}
	if _, err := fsExec(context.WithValue(context.Background(), actorKey{}, admin), w.Env, raw(t, proto.FSArgs{Username: "alice", UID: 10000, Req: proto.FSRequest{Op: "list"}})); err == nil {
		t.Error("fifth concurrent file operation must be refused")
	}
	close(block)
	for i := 0; i < fsMaxConcurrent; i++ {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

func TestDomainApplyWritesPreviewPage(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	s := spec("example.com", 10000, "alice")
	s.PreviewPage = true
	if _, err := w.apply(t, admin, s); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(w.home("alice"), "public_html/index.html")
	if !strings.Contains(read(t, p), "Mahbub Hasan") {
		t.Error("preview page content missing")
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	_ = os.WriteFile(p, []byte("mine"), 0o644)
	if _, err := w.apply(t, admin, s); err != nil {
		t.Fatal(err)
	}
	if read(t, p) != "mine" {
		t.Error("re-apply overwrote the user's file")
	}
}

func TestDomainApplyNoPreviewPage(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	// flag off, new folder
	if _, err := w.apply(t, admin, spec("example.com", 10000, "alice")); err != nil {
		t.Fatal(err)
	}
	// flag on, folder already there
	_ = os.MkdirAll(filepath.Join(w.home("alice"), "old"), 0o755)
	s := spec("other.com", 10000, "alice")
	s.DocRoot, s.PreviewPage = "old", true
	if _, err := w.apply(t, admin, s); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"public_html", "old"} {
		if _, err := os.Stat(filepath.Join(w.home("alice"), d, "index.html")); !os.IsNotExist(err) {
			t.Errorf("%s: unexpected index.html (%v)", d, err)
		}
	}
}

// the agent runs with UMask=0077
func TestDomainApplyPreviewPageModeIgnoresUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	s := spec("example.com", 10000, "alice")
	s.PreviewPage = true
	var chowned []int
	w.FChown = func(_ *os.File, uid, gid int) error { chowned = []int{uid, gid}; return nil }
	if _, err := w.apply(t, admin, s); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(w.home("alice"), "public_html/index.html"))
	if err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("stat: %v %v", st, err)
	}
	if len(chowned) != 2 || chowned[0] != 10000 || chowned[1] != 10000 {
		t.Errorf("owner: %v", chowned)
	}
}

// a full disk quota must not stop the domain from being added
func TestDomainApplyPreviewPageFailureIsAWarning(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	w.FChown = func(*os.File, int, int) error { return syscall.EDQUOT }
	s := spec("example.com", 10000, "alice")
	s.PreviewPage = true
	res, err := w.apply(t, admin, s)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := res.(proto.ActionResult); !ok || len(r.Warnings) != 1 {
		t.Errorf("result: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(w.home("alice"), "public_html/index.html")); !os.IsNotExist(err) {
		t.Errorf("partial page left behind: %v", err)
	}
}
