//go:build linux

package actions

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/hostrix/hostrix/internal/agent/mdb"
	"github.com/hostrix/hostrix/internal/proto"
)

// ---- fakes ----

type fakeSQL struct {
	mu        sync.Mutex
	stmts     []string
	hosts     map[string][]string // user -> hosts returned by SELECT Host
	sizes     map[string]int64
	importErr error
	imported  struct{ user, pass, db, body string }
	failOn    string
}

func (f *fakeSQL) Exec(_ context.Context, s string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stmts = append(f.stmts, s)
	if f.failOn != "" && strings.Contains(s, f.failOn) {
		return fmt.Errorf("injected failure")
	}
	return nil
}

func (f *fakeSQL) Query(_ context.Context, s string) ([][]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stmts = append(f.stmts, s)
	if strings.HasPrefix(s, "SELECT Host FROM mysql.user WHERE User=") {
		u := strings.Trim(strings.TrimPrefix(s, "SELECT Host FROM mysql.user WHERE User="), "'")
		var rows [][]string
		for _, h := range f.hosts[u] {
			rows = append(rows, []string{h})
		}
		return rows, nil
	}
	if strings.Contains(s, "information_schema.tables") {
		var rows [][]string
		for k, v := range f.sizes {
			rows = append(rows, []string{k, fmt.Sprint(v)})
		}
		return rows, nil
	}
	return nil, nil
}

func (f *fakeSQL) Import(_ context.Context, user, pass, db string, r io.Reader) (mdb.ImportResult, error) {
	b, _ := io.ReadAll(r)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.imported.user, f.imported.pass, f.imported.db, f.imported.body = user, pass, db, string(b)
	if f.importErr != nil {
		return mdb.ImportResult{Statements: 3, FailedAt: 3}, fmt.Errorf("statement 3: %w", f.importErr)
	}
	return mdb.ImportResult{Statements: strings.Count(string(b), ";")}, nil
}

func (f *fakeSQL) has(sub string) int {
	n := 0
	for _, s := range f.stmts {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

func (f *fakeSQL) reset() { f.stmts = nil }

// fake PowerDNS: just enough of the HTTP API (zones, rrset PATCH, cryptokeys).
type fakePDNS struct {
	mu      sync.Mutex
	zones   map[string]*fz
	patches int
	creates int
	srv     *httptest.Server
}

type fz struct {
	Kind, Account string
	DNSSEC        bool
	Sets          map[string]pdnsRRSet
}

func newFakePDNS(t *testing.T) *fakePDNS {
	f := &fakePDNS{zones: map[string]*fz{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakePDNS) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("X-API-Key") != "test-key" {
		http.Error(w, `{"error":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/api/v1/servers/localhost")
	body, _ := io.ReadAll(r.Body)
	switch {
	case p == "/zones" && r.Method == "POST":
		var z pdnsZone
		_ = json.Unmarshal(body, &z)
		if _, ok := f.zones[z.Name]; ok {
			http.Error(w, `{"error":"Conflict"}`, http.StatusConflict)
			return
		}
		nz := &fz{Kind: z.Kind, Account: z.Account, Sets: map[string]pdnsRRSet{}}
		for _, s := range z.RRSets {
			nz.Sets[s.Name+"|"+s.Type] = s
		}
		f.zones[z.Name] = nz
		f.creates++
		w.WriteHeader(201)
	case strings.HasSuffix(p, "/cryptokeys"):
		_, _ = w.Write([]byte(`[{"keytype":"csk","active":true,"ds":["12345 13 2 ABCDEF","12345 13 4 FEDCBA"]}]`))
	case strings.HasPrefix(p, "/zones/"):
		name := strings.TrimPrefix(p, "/zones/")
		z, ok := f.zones[name]
		switch {
		case !ok:
			http.Error(w, `{"error":"Not Found"}`, 404)
		case r.Method == "GET":
			out := pdnsZone{Name: name, Kind: z.Kind, Account: z.Account, DNSSEC: z.DNSSEC}
			keys := make([]string, 0, len(z.Sets))
			for k := range z.Sets {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				out.RRSets = append(out.RRSets, z.Sets[k])
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.Method == "DELETE":
			delete(f.zones, name)
			w.WriteHeader(204)
		case r.Method == "PUT":
			var m map[string]string
			_ = json.Unmarshal(body, &m)
			z.Kind = m["kind"]
			w.WriteHeader(204)
		case r.Method == "PATCH":
			var m struct{ RRSets []pdnsRRSet }
			_ = json.Unmarshal(body, &m)
			for _, s := range m.RRSets {
				k := s.Name + "|" + s.Type
				if s.ChangeType == "DELETE" {
					delete(z.Sets, k)
				} else {
					z.Sets[k] = s
				}
			}
			f.patches++
			w.WriteHeader(204)
		}
	default:
		http.Error(w, "unhandled "+p, 500)
	}
}

type svcT struct {
	*webT
	sql   *fakeSQL
	pdns  *fakePDNS
	chown [][3]any
}

func newSvc(t *testing.T) *svcT {
	w := newWebEnv(t)
	s := &svcT{webT: w, sql: &fakeSQL{hosts: map[string][]string{}, sizes: map[string]int64{}}, pdns: newFakePDNS(t)}
	root := w.root
	w.SQL = s.sql
	w.HTTP = s.pdns.srv.Client()
	w.Paths.PMADir = filepath.Join(root, "pma")
	w.Paths.PMAUser = "hostrix-pma"
	w.Paths.MariaDBConfDir = filepath.Join(root, "mysql-conf")
	w.Paths.PDNSConfDir = filepath.Join(root, "pdns.d")
	w.Paths.PDNSAPI = s.pdns.srv.URL
	w.Paths.PDNSKeyFile = filepath.Join(root, "pdns-api.key")
	w.Paths.FTPPasswd = filepath.Join(root, "ftp/pureftpd.passwd")
	w.Paths.FTPPDB = filepath.Join(root, "ftp/pureftpd.pdb")
	w.Paths.SSHKeysDir = filepath.Join(root, "ssh-keys")
	w.Paths.SFTPRoot = filepath.Join(root, "sftp")
	w.Plat.Family, w.Plat.ID = "debian", "ubuntu"
	_ = os.WriteFile(w.Paths.PDNSKeyFile, []byte("test-key\n"), 0o600)
	w.f.users["hostrix-pma"] = &pwEntry{Name: "hostrix-pma", UID: 990, GID: 990, Home: "/nonexistent"}
	w.Chown = func(p string, uid, gid int) error { s.chown = append(s.chown, [3]any{p, uid, gid}); return nil }
	w.addAccount("alice", 10000)
	w.addAccount("bobby", 10001)
	return s
}

func (s *svcT) call(t *testing.T, h Handler, actor proto.Actor, args any) (any, error) {
	t.Helper()
	return h(context.WithValue(context.Background(), actorKey{}, actor), s.Env, raw(t, args))
}

var (
	alice  = proto.Owner{Username: "alice", UID: 10000, GID: 10000}
	bobby  = proto.Owner{Username: "bobby", UID: 10001, GID: 10001}
	aliceA = proto.Actor{UserID: 2, Username: "alice", Role: "user"}
)

const goodHash = "*94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29"

// ---- MariaDB ----

func TestDBCreateDropAndPrefix(t *testing.T) {
	s := newSvc(t)
	if _, err := s.call(t, dbCreate, aliceA, proto.DBNameArgs{Owner: alice, Name: "alice_shop"}); err != nil {
		t.Fatal(err)
	}
	if s.sql.stmts[0] != "CREATE DATABASE IF NOT EXISTS `alice_shop` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci" {
		t.Errorf("stmt: %s", s.sql.stmts[0])
	}
	if _, err := s.call(t, dbDrop, aliceA, proto.DBNameArgs{Owner: alice, Name: "alice_shop"}); err != nil {
		t.Fatal(err)
	}
	if s.sql.has("DROP DATABASE IF EXISTS `alice_shop`") != 1 {
		t.Errorf("drop: %v", s.sql.stmts)
	}
	s.sql.reset()
	bad := []string{"shop", "bobby_shop", "alice_x`; DROP DATABASE mysql; --", "alice_a'b", "alice_a;b", "mysql", "alice_", "alice_A", "alice_\n", "../x", "alice_a b"}
	for _, n := range bad {
		if _, err := s.call(t, dbCreate, aliceA, proto.DBNameArgs{Owner: alice, Name: n}); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
	// a user cannot act for another account
	if _, err := s.call(t, dbCreate, aliceA, proto.DBNameArgs{Owner: bobby, Name: "bobby_x"}); err == nil {
		t.Error("cross-account create accepted")
	}
	if len(s.sql.stmts) != 0 {
		t.Errorf("SQL ran for invalid input: %v", s.sql.stmts)
	}
}

func TestDBUserApply(t *testing.T) {
	s := newSvc(t)
	s.sql.hosts["alice_app"] = []string{"localhost", "198.51.100.9"} // the second host is no longer wanted
	_, err := s.call(t, dbUserApply, aliceA, proto.DBUserApplyArgs{Owner: alice, Name: "alice_app", Hash: goodHash, Hosts: []string{"localhost", "203.0.113.0/255.255.255.0"}, MaxConns: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"CREATE USER IF NOT EXISTS 'alice_app'@'localhost' IDENTIFIED BY PASSWORD '" + goodHash + "'",
		"ALTER USER 'alice_app'@'203.0.113.0/255.255.255.0' IDENTIFIED BY PASSWORD '" + goodHash + "' WITH MAX_USER_CONNECTIONS 10",
		"DROP USER IF EXISTS 'alice_app'@'198.51.100.9'",
	} {
		if s.sql.has(want) != 1 {
			t.Errorf("missing %q in %v", want, s.sql.stmts)
		}
	}
	if s.sql.has("DROP USER IF EXISTS 'alice_app'@'localhost'") != 0 {
		t.Error("wanted host dropped")
	}
	s.sql.reset()
	for name, a := range map[string]proto.DBUserApplyArgs{
		"password not hash":  {Owner: alice, Name: "alice_app", Hash: "secret", Hosts: []string{"localhost"}},
		"hash injection":     {Owner: alice, Name: "alice_app", Hash: goodHash + "'; DROP USER root", Hosts: []string{"localhost"}},
		"wildcard host":      {Owner: alice, Name: "alice_app", Hash: goodHash, Hosts: []string{"%"}},
		"quote in host":      {Owner: alice, Name: "alice_app", Hash: goodHash, Hosts: []string{"1.2.3.4'--"}},
		"dns host":           {Owner: alice, Name: "alice_app", Hash: goodHash, Hosts: []string{"evil.example.com"}},
		"no hosts":           {Owner: alice, Name: "alice_app", Hash: goodHash},
		"foreign prefix":     {Owner: alice, Name: "bobby_app", Hash: goodHash, Hosts: []string{"localhost"}},
		"root":               {Owner: alice, Name: "root", Hash: goodHash, Hosts: []string{"localhost"}},
		"too many conns":     {Owner: alice, Name: "alice_app", Hash: goodHash, Hosts: []string{"localhost"}, MaxConns: 100000},
		"user name injected": {Owner: alice, Name: "alice_a'@'%", Hash: goodHash, Hosts: []string{"localhost"}},
	} {
		if _, err := s.call(t, dbUserApply, aliceA, a); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if len(s.sql.stmts) != 0 {
		t.Errorf("SQL ran for invalid input: %v", s.sql.stmts)
	}
}

func TestDBGrants(t *testing.T) {
	s := newSvc(t)
	s.sql.hosts["alice_app"] = []string{"localhost"}
	_, err := s.call(t, dbGrants, aliceA, proto.DBGrantsArgs{Owner: alice, User: "alice_app", Hosts: []string{"localhost"},
		Grants: []proto.DBGrant{{Database: "alice_shop", Privileges: []string{"select", "INSERT", "update"}}, {Database: "alice_blog", Privileges: []string{"SELECT", "ALL"}}}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'alice_app'@'localhost'",
		"GRANT INSERT, SELECT, UPDATE ON `alice\\_shop`.* TO 'alice_app'@'localhost'", // "_" escaped: literal, not wildcard
		"GRANT ALL PRIVILEGES ON `alice\\_blog`.* TO 'alice_app'@'localhost'",         // ALL absorbs the rest
	}
	for _, w := range want {
		if s.sql.has(w) != 1 {
			t.Errorf("missing %q in %v", w, s.sql.stmts)
		}
	}
	// revoke comes first so the result is exactly the requested set
	if !strings.HasPrefix(s.sql.stmts[1], "REVOKE") {
		t.Errorf("order: %v", s.sql.stmts)
	}
	s.sql.reset()
	for name, g := range map[string]proto.DBGrant{
		"GRANT OPTION": {Database: "alice_shop", Privileges: []string{"GRANT OPTION"}},
		"FILE":         {Database: "alice_shop", Privileges: []string{"FILE"}},
		"SUPER":        {Database: "alice_shop", Privileges: []string{"SUPER"}},
		"other tenant": {Database: "bobby_shop", Privileges: []string{"SELECT"}},
		"global":       {Database: "*", Privileges: []string{"SELECT"}},
		"wildcard db":  {Database: "alice_%", Privileges: []string{"SELECT"}},
		"stacked":      {Database: "alice_x", Privileges: []string{"SELECT ON *.* TO 'root'@'%' --"}},
	} {
		if _, err := s.call(t, dbGrants, aliceA, proto.DBGrantsArgs{Owner: alice, User: "alice_app", Hosts: []string{"localhost"}, Grants: []proto.DBGrant{g}}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if s.sql.has("GRANT") != 0 || s.sql.has("REVOKE") != 0 {
		t.Errorf("SQL ran for invalid input: %v", s.sql.stmts)
	}
	// unknown user/host: refused with a clear error, not silently ignored
	if _, err := s.call(t, dbGrants, aliceA, proto.DBGrantsArgs{Owner: alice, User: "alice_nobody", Hosts: []string{"localhost"}}); err == nil {
		t.Error("grant for a nonexistent user accepted")
	}
}

func TestDBUserDropStatsMaintain(t *testing.T) {
	s := newSvc(t)
	s.sql.hosts["alice_app"] = []string{"localhost", "203.0.113.5"}
	if _, err := s.call(t, dbUserDrop, aliceA, proto.DBNameArgs{Owner: alice, Name: "alice_app"}); err != nil {
		t.Fatal(err)
	}
	if s.sql.has("DROP USER IF EXISTS 'alice_app'@'localhost'") != 1 || s.sql.has("DROP USER IF EXISTS 'alice_app'@'203.0.113.5'") != 1 {
		t.Errorf("%v", s.sql.stmts)
	}
	s.sql.sizes["alice_shop"] = 4096
	out, err := s.call(t, dbStats, aliceA, proto.DBStatsArgs{Owner: alice, Names: []string{"alice_shop", "alice_empty"}})
	if err != nil {
		t.Fatal(err)
	}
	r := out.(proto.DBStatsResult)
	if r.Sizes["alice_shop"] != 4096 || r.Sizes["alice_empty"] != 0 || len(r.Sizes) != 2 {
		t.Errorf("%+v", r)
	}
	if _, err := s.call(t, dbStats, aliceA, proto.DBStatsArgs{Owner: alice, Names: []string{"bobby_x"}}); err == nil {
		t.Error("stats for another account's database accepted")
	}
	if _, err := s.call(t, dbMaintain, aliceA, proto.DBMaintainArgs{Owner: alice, Name: "alice_shop", Op: "optimize"}); err != nil {
		t.Fatal(err)
	}
	if s.f.called("mariadb-check --optimize alice_shop") != 1 {
		t.Errorf("%v", s.f.calls)
	}
	for _, op := range []string{"", "drop", "--all-databases", "optimize; id"} {
		if _, err := s.call(t, dbMaintain, aliceA, proto.DBMaintainArgs{Owner: alice, Name: "alice_shop", Op: op}); err == nil {
			t.Errorf("op %q accepted", op)
		}
	}
}

func readFile(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
}

func TestDBDump(t *testing.T) {
	needRoot(t) // hands files to the tenant uid; CI runs this package again under sudo
	s := newSvc(t)
	out, err := s.call(t, dbDump, aliceA, proto.DBNameArgs{Owner: alice, Name: "alice_shop"})
	if err != nil {
		t.Fatal(err)
	}
	res := out.(proto.DBFileResult)
	if !strings.HasPrefix(res.Path, "backups/mysql/alice_shop-") || !strings.HasSuffix(res.Path, ".sql.gz") {
		t.Fatalf("path %s", res.Path)
	}
	full := filepath.Join(s.home("alice"), res.Path)
	st, err := os.Stat(full)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v %v", st, err)
	}
	f, _ := os.Open(full)
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(gz)
	if !strings.Contains(string(body), "CREATE TABLE") {
		t.Errorf("dump body: %q", body)
	}
	if s.f.called("mariadb-dump --single-transaction --routines --events --triggers --skip-lock-tables --default-character-set=utf8mb4 alice_shop") != 1 {
		t.Errorf("dump argv: %v", s.f.calls)
	}
	// a symlinked backups/ directory must not redirect the write outside the home
	outside := t.TempDir()
	_ = os.RemoveAll(filepath.Join(s.home("alice"), "backups"))
	_ = os.Symlink(outside, filepath.Join(s.home("alice"), "backups"))
	if _, err := s.call(t, dbDump, aliceA, proto.DBNameArgs{Owner: alice, Name: "alice_shop"}); err == nil {
		t.Error("dump followed a symlinked backups directory")
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Errorf("dump wrote outside the home: %v", ents)
	}
}

func TestDBImport(t *testing.T) {
	needRoot(t) // hands files to the tenant uid; CI runs this package again under sudo
	s := newSvc(t)
	home := s.home("alice")
	write := func(rel, body string, uid int) string {
		p := filepath.Join(home, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if strings.HasSuffix(rel, ".gz") {
			f, _ := os.Create(p)
			gz := gzip.NewWriter(f)
			_, _ = gz.Write([]byte(body))
			_ = gz.Close()
			_ = f.Close()
		} else {
			_ = os.WriteFile(p, []byte(body), 0o600)
		}
		_ = os.Chown(p, uid, uid)
		return p
	}
	write("imp/a.sql", "CREATE TABLE t(id INT);\nINSERT INTO t VALUES (1);\n", 10000)
	write("imp/b.sql.gz", "SELECT 1;\n", 10000)
	args := func(p string) proto.DBImportArgs {
		return proto.DBImportArgs{Owner: alice, Name: "alice_shop", Path: p}
	}

	out, err := s.call(t, dbImport, aliceA, args("imp/a.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.(proto.DBMaintainResult).Output, "2 statements") {
		t.Errorf("%+v", out)
	}
	im := s.sql.imported
	if !strings.HasPrefix(im.user, "hxtmp_") || im.db != "alice_shop" || im.pass == "" {
		t.Errorf("import must use a throw-away user limited to the database: %+v", im)
	}
	// the throw-away user is scoped to exactly this database, never global, and dropped afterwards
	if s.sql.has("GRANT ALL PRIVILEGES ON `alice\\_shop`.* TO '"+im.user+"'") != 1 || s.sql.has("ON *.*") != 0 {
		t.Errorf("grants: %v", s.sql.stmts)
	}
	if last := s.sql.stmts[len(s.sql.stmts)-1]; !strings.HasPrefix(last, "DROP USER IF EXISTS '"+im.user+"'") {
		t.Errorf("temporary user not dropped: %s", last)
	}
	// gzip is transparently decoded
	if _, err := s.call(t, dbImport, aliceA, args("imp/b.sql.gz")); err != nil || s.sql.imported.body != "SELECT 1;\n" {
		t.Errorf("gz import: %v %q", err, s.sql.imported.body)
	}
	// a failing import reports the statement number, hides the temp user name and still cleans up
	s.sql.importErr = fmt.Errorf("Error 1050: Table 't' already exists")
	s.sql.reset()
	_, err = s.call(t, dbImport, aliceA, args("imp/a.sql"))
	if err == nil || !strings.Contains(err.Error(), "statement 3") || strings.Contains(err.Error(), "hxtmp_") {
		t.Errorf("failure message: %v", err)
	}
	if s.sql.has("DROP USER IF EXISTS 'hxtmp_") != 1 {
		t.Error("temp user leaked after a failed import")
	}
	s.sql.importErr = nil

	// refusals (none of these may reach the database)
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "evil.sql"), []byte("DROP DATABASE mysql;"), 0o644)
	_ = os.Symlink(filepath.Join(outside, "evil.sql"), filepath.Join(home, "imp/link.sql"))
	_ = os.Symlink(outside, filepath.Join(home, "imp/dirlink"))
	write("imp/other.sql", "SELECT 2;", 10001) // not owned by alice
	_ = os.WriteFile(filepath.Join(home, "imp/notsql.txt"), []byte("x"), 0o600)
	_ = os.Chown(filepath.Join(home, "imp/notsql.txt"), 10000, 10000)
	_ = os.Mkdir(filepath.Join(home, "imp/dir.sql"), 0o755)
	s.sql.reset()
	for name, p := range map[string]string{
		"symlinked file": "imp/link.sql", "symlinked dir": "imp/dirlink/evil.sql", "other owner": "imp/other.sql",
		"wrong extension": "imp/notsql.txt", "traversal": "../bobby/public_html/x.sql", "absolute": "/etc/passwd.sql",
		"directory": "imp/dir.sql", "missing": "imp/none.sql", "dotdot mid": "imp/../imp/a.sql/../b.sql",
	} {
		if _, err := s.call(t, dbImport, aliceA, args(p)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if s.sql.has("hxtmp_") != 0 {
		t.Errorf("a temporary user was created for a refused import: %v", s.sql.stmts)
	}
}

func TestDBSSOAndReaper(t *testing.T) {
	s := newSvc(t)
	out, err := s.call(t, dbSSO, aliceA, proto.DBSSOArgs{Owner: alice, Databases: []string{"alice_shop", "alice_blog"}})
	if err != nil {
		t.Fatal(err)
	}
	res := out.(proto.DBSSOResult)
	if len(res.Token) < 40 || res.ExpiresIn != 60 {
		t.Fatalf("%+v", res)
	}
	p := filepath.Join(s.Paths.PMADir, "sso", res.Token)
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("token file: %v %v", st, err)
	}
	var tok ssoToken
	_ = json.Unmarshal([]byte(readFile(t, p)), &tok)
	if !strings.HasPrefix(tok.User, "hxsso_") && !strings.HasPrefix(tok.User, "hxtmp_") {
		t.Errorf("token user %q", tok.User)
	}
	// readable by the phpMyAdmin pool only
	found := false
	for _, c := range s.chown {
		if c[0] == p && c[1] == 990 {
			found = true
		}
	}
	if !found {
		t.Errorf("token not handed to the pma user: %v", s.chown)
	}
	for _, d := range []string{"alice\\_shop", "alice\\_blog"} {
		if s.sql.has("GRANT ALL PRIVILEGES ON `"+d+"`.* TO '"+tok.User+"'") != 1 {
			t.Errorf("missing grant on %s: %v", d, s.sql.stmts)
		}
	}
	if s.sql.has("ON *.*") != 0 {
		t.Error("SSO user got global privileges")
	}
	if _, err := s.call(t, dbSSO, aliceA, proto.DBSSOArgs{Owner: alice, Databases: []string{"bobby_secret"}}); err == nil {
		t.Error("SSO for another tenant's database accepted")
	}
	if _, err := s.call(t, dbSSO, aliceA, proto.DBSSOArgs{Owner: alice}); err == nil {
		t.Error("SSO without databases accepted")
	}

	// reaper: expired token file removed; temp user dropped once its session window passed
	users := s.loadSSOUsers()
	if len(users) != 1 {
		t.Fatalf("registry: %v", users)
	}
	expired := filepath.Join(s.Paths.PMADir, "sso", "expiredtoken")
	_ = os.WriteFile(expired, []byte(`{"user":"x","pass":"y","exp":1}`), 0o600)
	s.sql.reset()
	s.ReapSSO(context.Background())
	if _, err := os.Stat(expired); !os.IsNotExist(err) {
		t.Error("expired token not removed")
	}
	if _, err := os.Stat(p); err != nil {
		t.Error("live token removed too early")
	}
	if s.sql.has("DROP USER") != 0 {
		t.Error("live SSO user dropped too early")
	}
	for u := range users {
		users[u] = 1
	}
	_ = s.saveSSOUsers(users)
	s.ReapSSO(context.Background())
	if s.sql.has("DROP USER IF EXISTS '"+tok.User+"'@'localhost'") != 1 || len(s.loadSSOUsers()) != 0 {
		t.Errorf("expired session user not reaped: %v", s.sql.stmts)
	}
	// without phpMyAdmin installed the action says so
	delete(s.f.users, "hostrix-pma")
	if _, err := s.call(t, dbSSO, aliceA, proto.DBSSOArgs{Owner: alice, Databases: []string{"alice_shop"}}); err == nil {
		t.Error("SSO without phpMyAdmin must fail")
	}
}

func TestDBRemoteAccess(t *testing.T) {
	s := newSvc(t)
	admin := proto.Actor{Username: "boss", Role: "admin"}
	if _, err := s.call(t, dbRemote, admin, proto.DBRemoteArgs{Enable: true}); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(s.Paths.MariaDBConfDir, "99-hostrix-remote.cnf")
	if !strings.Contains(readFile(t, conf), "bind-address = 0.0.0.0") || s.f.called("systemctl restart mariadb.service") != 1 {
		t.Errorf("enable: %v", s.f.calls)
	}
	if _, err := s.call(t, dbRemote, admin, proto.DBRemoteArgs{Enable: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(conf); !os.IsNotExist(err) {
		t.Error("config not removed")
	}
	// failing restart restores the previous state
	s.f.failOn = "systemctl restart mariadb.service"
	if _, err := s.call(t, dbRemote, admin, proto.DBRemoteArgs{Enable: true}); err == nil {
		t.Fatal("expected failure")
	}
	if _, err := os.Stat(conf); !os.IsNotExist(err) {
		t.Error("config must be rolled back when MariaDB cannot restart")
	}
	// the registry gives it to admins only
	reg := Registry()
	if reg[proto.ActDBRemote].MinRole != "admin" || reg[proto.ActDNSCluster].MinRole != "admin" {
		t.Error("remote access / cluster must be admin-only")
	}
}

// ---- DNS ----

func zoneSpec(owner proto.Owner, name string, recs ...proto.DNSRecord) proto.DNSZoneSpec {
	return proto.DNSZoneSpec{Owner: owner, Name: name, Kind: "Native", Nameservers: []string{"ns1.panel.test", "ns2.panel.test"},
		SOA: proto.DNSSOA{Primary: "ns1.panel.test", Hostmaster: "admin.panel.test", Refresh: 10800, Retry: 3600, Expire: 604800, Minimum: 3600}, Records: recs}
}

func rec(name, typ, content string) proto.DNSRecord {
	return proto.DNSRecord{Name: name, Type: typ, TTL: 3600, Content: content}
}

func (f *fakePDNS) set(zone, name, typ string) (pdnsRRSet, bool) {
	z := f.zones[zone+"."]
	if z == nil {
		return pdnsRRSet{}, false
	}
	s, ok := z.Sets[name+"|"+typ]
	return s, ok
}

func TestDNSZoneLifecycle(t *testing.T) {
	s := newSvc(t)
	spec := zoneSpec(alice, "example.com", rec("@", "A", "203.0.113.7"), rec("www", "CNAME", "example.com"), rec("@", "MX", "10 mail.example.com"), rec("@", "TXT", "v=spf1 a mx ~all"))
	if _, err := s.call(t, dnsZoneApply, aliceA, spec); err != nil {
		t.Fatal(err)
	}
	z := s.pdns.zones["example.com."]
	if z == nil || z.Account != "alice" || z.Kind != "Native" {
		t.Fatalf("zone: %+v", z)
	}
	for _, c := range [][3]string{{"example.com.", "SOA", "ns1.panel.test. admin.panel.test. 1 10800 3600 604800 3600"}, {"example.com.", "A", "203.0.113.7"},
		{"www.example.com.", "CNAME", "example.com."}, {"example.com.", "MX", "10 mail.example.com."}, {"example.com.", "TXT", `"v=spf1 a mx ~all"`}} {
		set, ok := s.pdns.set("example.com", c[0], c[1])
		if !ok || len(set.Records) != 1 || set.Records[0].Content != c[2] {
			t.Errorf("rrset %v: %+v", c, set)
		}
	}
	if ns, _ := s.pdns.set("example.com", "example.com.", "NS"); len(ns.Records) != 2 {
		t.Errorf("NS: %+v", ns)
	}

	// identical re-apply changes nothing (no PATCH, so the serial is not bumped)
	before := s.pdns.patches
	if _, err := s.call(t, dnsZoneApply, aliceA, spec); err != nil {
		t.Fatal(err)
	}
	if s.pdns.patches != before || s.pdns.creates != 1 {
		t.Errorf("no-op apply sent changes: patches %d->%d creates %d", before, s.pdns.patches, s.pdns.creates)
	}

	// change: A moved, www removed, new record added; ACME challenge survives
	s.pdns.zones["example.com."].Sets["_acme-challenge.example.com.|TXT"] = pdnsRRSet{Name: "_acme-challenge.example.com.", Type: "TXT", TTL: 60, Records: []pdnsRecord{{Content: `"keepme"`}}}
	spec2 := zoneSpec(alice, "example.com", rec("@", "A", "203.0.113.99"), rec("blog", "A", "203.0.113.50"), rec("@", "MX", "10 mail.example.com"), rec("@", "TXT", "v=spf1 a mx ~all"))
	if _, err := s.call(t, dnsZoneApply, aliceA, spec2); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.pdns.set("example.com", "example.com.", "A"); a.Records[0].Content != "203.0.113.99" {
		t.Errorf("A not updated: %+v", a)
	}
	if _, ok := s.pdns.set("example.com", "www.example.com.", "CNAME"); ok {
		t.Error("removed record still published")
	}
	if _, ok := s.pdns.set("example.com", "blog.example.com.", "A"); !ok {
		t.Error("new record missing")
	}
	if _, ok := s.pdns.set("example.com", "_acme-challenge.example.com.", "TXT"); !ok {
		t.Error("apply deleted an ACME challenge it does not own")
	}

	// another account cannot take over or delete the zone
	if _, err := s.call(t, dnsZoneApply, proto.Actor{Username: "bobby", Role: "user"}, zoneSpec(bobby, "example.com")); err == nil {
		t.Error("zone takeover accepted")
	}
	if _, err := s.call(t, dnsZoneRemove, proto.Actor{Username: "bobby", Role: "user"}, proto.DNSZoneRemoveArgs{Owner: bobby, Name: "example.com"}); err == nil {
		t.Error("foreign zone removal accepted")
	}
	if _, err := s.call(t, dnsZoneRemove, aliceA, proto.DNSZoneRemoveArgs{Owner: alice, Name: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if s.pdns.zones["example.com."] != nil {
		t.Error("zone not removed")
	}
	if _, err := s.call(t, dnsZoneRemove, aliceA, proto.DNSZoneRemoveArgs{Owner: alice, Name: "example.com"}); err != nil {
		t.Errorf("removal must be idempotent: %v", err)
	}
}

func TestDNSValidationNeverReachesPowerDNS(t *testing.T) {
	s := newSvc(t)
	bads := map[string]proto.DNSZoneSpec{
		"bad zone name":  zoneSpec(alice, "exa mple.com"),
		"bad content":    zoneSpec(alice, "example.com", rec("@", "A", "not-an-ip")),
		"apex cname":     zoneSpec(alice, "example.com", rec("@", "CNAME", "x.example.net")),
		"cname + a":      zoneSpec(alice, "example.com", rec("w", "CNAME", "x.example.net"), rec("w", "A", "1.2.3.4")),
		"name injection": zoneSpec(alice, "example.com", rec("a.b\"; evil", "A", "1.2.3.4")),
		"bad kind":       func() proto.DNSZoneSpec { z := zoneSpec(alice, "example.com"); z.Kind = "Slave"; return z }(),
		"no nameservers": func() proto.DNSZoneSpec { z := zoneSpec(alice, "example.com"); z.Nameservers = nil; return z }(),
		"bad ns": func() proto.DNSZoneSpec {
			z := zoneSpec(alice, "example.com")
			z.Nameservers = []string{"ns 1"}
			return z
		}(),
		"bad soa":       func() proto.DNSZoneSpec { z := zoneSpec(alice, "example.com"); z.SOA.Retry = 1; return z }(),
		"foreign owner": zoneSpec(bobby, "example.com"),
	}
	for name, spec := range bads {
		if _, err := s.call(t, dnsZoneApply, aliceA, spec); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if s.pdns.creates != 0 || s.pdns.patches != 0 || len(s.pdns.zones) != 0 {
		t.Error("invalid input reached PowerDNS")
	}
}

func TestDNSSEC(t *testing.T) {
	s := newSvc(t)
	spec := zoneSpec(alice, "example.com", rec("@", "A", "203.0.113.7"))
	spec.DNSSEC = true
	out, err := s.call(t, dnsZoneApply, aliceA, spec)
	if err != nil {
		t.Fatal(err)
	}
	if s.f.called("pdnsutil secure-zone example.com") != 1 {
		t.Errorf("secure-zone not run: %v", s.f.calls)
	}
	if ds := out.(proto.DNSZoneResult).DS; len(ds) != 1 || !strings.Contains(ds[0], " 2 ") {
		t.Errorf("DS records (SHA-256 only): %v", ds)
	}
	s.pdns.zones["example.com."].DNSSEC = true // as PowerDNS would after secure-zone
	spec.DNSSEC = false
	if _, err := s.call(t, dnsZoneApply, aliceA, spec); err != nil {
		t.Fatal(err)
	}
	if s.f.called("pdnsutil disable-dnssec example.com") != 1 {
		t.Errorf("disable-dnssec not run: %v", s.f.calls)
	}
}

func TestDNSACMEChallenges(t *testing.T) {
	s := newSvc(t)
	if _, err := s.call(t, dnsZoneApply, aliceA, zoneSpec(alice, "example.com", rec("@", "A", "1.2.3.4"))); err != nil {
		t.Fatal(err)
	}
	v1, v2 := strings.Repeat("a", 43), strings.Repeat("b", 43)
	ch := func(op, val string) proto.DNSACMEArgs {
		return proto.DNSACMEArgs{Owner: alice, Zone: "example.com", Host: "_acme-challenge", Value: val, Op: op}
	}
	for _, a := range []proto.DNSACMEArgs{ch("present", v1), ch("present", v2)} { // apex + wildcard publish two values at one name
		if _, err := s.call(t, dnsACME, aliceA, a); err != nil {
			t.Fatal(err)
		}
	}
	set, _ := s.pdns.set("example.com", "_acme-challenge.example.com.", "TXT")
	if len(set.Records) != 2 || set.TTL != 60 {
		t.Fatalf("two challenge values must coexist: %+v", set)
	}
	if _, err := s.call(t, dnsACME, aliceA, ch("cleanup", v1)); err != nil {
		t.Fatal(err)
	}
	set, _ = s.pdns.set("example.com", "_acme-challenge.example.com.", "TXT")
	if len(set.Records) != 1 || set.Records[0].Content != `"`+v2+`"` {
		t.Errorf("after cleanup: %+v", set)
	}
	if _, err := s.call(t, dnsACME, aliceA, ch("cleanup", v2)); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.pdns.set("example.com", "_acme-challenge.example.com.", "TXT"); ok {
		t.Error("empty challenge rrset must be deleted")
	}
	for name, a := range map[string]proto.DNSACMEArgs{
		"not a challenge host": {Owner: alice, Zone: "example.com", Host: "www", Value: v1, Op: "present"},
		"bad value":            {Owner: alice, Zone: "example.com", Host: "_acme-challenge", Value: `x"; evil`, Op: "present"},
		"bad op":               {Owner: alice, Zone: "example.com", Host: "_acme-challenge", Value: v1, Op: "wipe"},
		"unknown zone":         {Owner: alice, Zone: "nope.org", Host: "_acme-challenge", Value: v1, Op: "present"},
		"other tenant":         {Owner: bobby, Zone: "example.com", Host: "_acme-challenge", Value: v1, Op: "present"},
	} {
		if _, err := s.call(t, dnsACME, aliceA, a); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDNSCluster(t *testing.T) {
	s := newSvc(t)
	admin := proto.Actor{Username: "boss", Role: "admin"}
	if _, err := s.call(t, dnsCluster, admin, proto.DNSClusterArgs{Secondaries: []string{"203.0.113.20", "2001:db8::20"}}); err != nil {
		t.Fatal(err)
	}
	conf := readFile(t, filepath.Join(s.Paths.PDNSConfDir, "hostrix-cluster.conf"))
	for _, w := range []string{"primary=yes", "allow-axfr-ips=127.0.0.1,2001:db8::20,203.0.113.20", "also-notify=2001:db8::20,203.0.113.20"} {
		if !strings.Contains(conf, w) {
			t.Errorf("missing %q in %s", w, conf)
		}
	}
	if s.f.called("systemctl restart pdns.service") != 1 {
		t.Errorf("%v", s.f.calls)
	}
	for _, bad := range []string{"127.0.0.1", "0.0.0.0", "not-an-ip", "1.2.3.4,5.6.7.8", "ns.example.com", "1.2.3.4\nevil=1"} {
		if _, err := s.call(t, dnsCluster, admin, proto.DNSClusterArgs{Secondaries: []string{bad}}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := s.call(t, dnsCluster, admin, proto.DNSClusterArgs{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.Paths.PDNSConfDir, "hostrix-cluster.conf")); !os.IsNotExist(err) {
		t.Error("cluster config not removed")
	}
}

func TestPowerDNSAuthFailureIsReported(t *testing.T) {
	s := newSvc(t)
	_ = os.WriteFile(s.Paths.PDNSKeyFile, []byte("wrong"), 0o600)
	if _, err := s.call(t, dnsZoneApply, aliceA, zoneSpec(alice, "example.com")); err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Errorf("auth failure must surface: %v", err)
	}
	s.Paths.PDNSAPI = "http://127.0.0.1:1"
	_ = os.WriteFile(s.Paths.PDNSKeyFile, []byte("test-key"), 0o600)
	if _, err := s.call(t, dnsZoneApply, aliceA, zoneSpec(alice, "example.com")); err == nil || !strings.Contains(err.Error(), "not reachable") {
		t.Errorf("unreachable: %v", err)
	}
}

// ---- FTP ----

const bhash = "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"

func TestFTPSync(t *testing.T) {
	s := newSvc(t)
	// another tenant's entry already exists and must survive
	_ = os.MkdirAll(filepath.Dir(s.Paths.FTPPasswd), 0o755)
	other := "bobby_ftp:" + bhash + ":10001:10001::/home/bobby/public_html/./:::::5::::::\n"
	_ = os.WriteFile(s.Paths.FTPPasswd, []byte(other), 0o600)

	_, err := s.call(t, ftpSync, aliceA, proto.FTPSyncArgs{Owner: alice, Accounts: []proto.FTPAccount{
		{Username: "alice_ftp", Hash: bhash, HomeSubdir: "public_html", QuotaMB: 500}, {Username: "alice_dev", Hash: bhash, HomeSubdir: "public_html/dev"}}})
	if err != nil {
		t.Fatal(err)
	}
	got := readFile(t, s.Paths.FTPPasswd)
	if !strings.Contains(got, other) {
		t.Error("another tenant's FTP entry was lost")
	}
	home := s.home("alice")
	if !strings.Contains(got, "alice_ftp:"+bhash+":10000:10000::"+home+"/public_html/./:::::5::500:") || !strings.Contains(got, "alice_dev:"+bhash+":10000:10000::"+home+"/public_html/dev/./") {
		t.Errorf("entries:\n%s", got)
	}
	if st, _ := os.Stat(s.Paths.FTPPasswd); st.Mode().Perm() != 0o600 {
		t.Errorf("passwd file mode %o", st.Mode().Perm())
	}
	if s.f.called("pure-pw mkdb "+s.Paths.FTPPDB+" -f "+s.Paths.FTPPasswd) != 1 {
		t.Errorf("mkdb: %v", s.f.calls)
	}
	if _, err := os.Stat(filepath.Join(home, "public_html/dev")); err != nil {
		t.Error("home subdir not created")
	}
	// replacing the set removes accounts that are no longer listed (alice only)
	if _, err := s.call(t, ftpSync, aliceA, proto.FTPSyncArgs{Owner: alice, Accounts: []proto.FTPAccount{{Username: "alice_ftp", Hash: bhash, HomeSubdir: "public_html"}}}); err != nil {
		t.Fatal(err)
	}
	got = readFile(t, s.Paths.FTPPasswd)
	if strings.Contains(got, "alice_dev") || !strings.Contains(got, "bobby_ftp") {
		t.Errorf("replace semantics:\n%s", got)
	}

	// invalid input never touches the file
	before := readFile(t, s.Paths.FTPPasswd)
	_ = os.Symlink(t.TempDir(), filepath.Join(home, "escape"))
	for name, a := range map[string]proto.FTPAccount{
		"foreign prefix":  {Username: "bobby_x", Hash: bhash, HomeSubdir: "public_html"},
		"colon in name":   {Username: "alice_a:b", Hash: bhash, HomeSubdir: "public_html"},
		"plaintext":       {Username: "alice_x", Hash: "password", HomeSubdir: "public_html"},
		"newline hash":    {Username: "alice_x", Hash: bhash + "\nroot:x:0:0", HomeSubdir: "public_html"},
		"traversal":       {Username: "alice_x", Hash: bhash, HomeSubdir: "../bobby"},
		"absolute":        {Username: "alice_x", Hash: bhash, HomeSubdir: "/"},
		"symlink escape":  {Username: "alice_x", Hash: bhash, HomeSubdir: "escape"},
		"quota too big":   {Username: "alice_x", Hash: bhash, HomeSubdir: "public_html", QuotaMB: 1 << 30},
		"colon in subdir": {Username: "alice_x", Hash: bhash, HomeSubdir: "a:b"},
	} {
		if _, err := s.call(t, ftpSync, aliceA, proto.FTPSyncArgs{Owner: alice, Accounts: []proto.FTPAccount{a}}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if readFile(t, s.Paths.FTPPasswd) != before {
		t.Error("invalid input modified the passwd file")
	}
	// a failing mkdb restores the previous file
	s.f.failOn = "pure-pw mkdb"
	if _, err := s.call(t, ftpSync, aliceA, proto.FTPSyncArgs{Owner: alice, Accounts: []proto.FTPAccount{{Username: "alice_new", Hash: bhash, HomeSubdir: "public_html"}}}); err == nil {
		t.Fatal("expected failure")
	}
	if readFile(t, s.Paths.FTPPasswd) != before {
		t.Error("passwd file not restored after mkdb failure")
	}
	s.f.failOn = ""
	// account deletion removes its entries only
	if w := s.removeAccountFTP(context.Background(), 10000); len(w) != 0 {
		t.Error(w)
	}
	if got := readFile(t, s.Paths.FTPPasswd); strings.Contains(got, "alice_") || !strings.Contains(got, "bobby_ftp") {
		t.Errorf("cleanup:\n%s", got)
	}
}

// ---- SSH / SFTP / shell ----

func edPub(t *testing.T) string {
	t.Helper()
	return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@laptop"
}

func TestSSHSync(t *testing.T) {
	s := newSvc(t)
	_, err := s.call(t, sshSync, aliceA, proto.SSHSyncArgs{Owner: alice, Keys: []string{edPub(t)}, Shell: "none"})
	if err != nil {
		t.Fatal(err)
	}
	keys := readFile(t, filepath.Join(s.Paths.SSHKeysDir, "alice"))
	if !strings.HasPrefix(keys, "no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-user-rc ssh-ed25519 AAAA") {
		t.Errorf("key line must carry restrictions: %s", keys)
	}
	if st, _ := os.Stat(filepath.Join(s.Paths.SSHKeysDir, "alice")); st.Mode().Perm() != 0o644 {
		t.Errorf("keys file mode %o (root-owned, tenant cannot edit)", st.Mode().Perm())
	}
	unit := readFile(t, filepath.Join(s.Paths.SystemdDir, `srv-hostrix\x2dsftp-alice-home.mount`))
	if !strings.Contains(unit, "What="+s.home("alice")) || !strings.Contains(unit, "Where="+filepath.Join(s.Paths.SFTPRoot, "alice", "home")) || !strings.Contains(unit, "Options=bind") {
		t.Errorf("mount unit:\n%s", unit)
	}
	if st, err := os.Stat(filepath.Join(s.Paths.SFTPRoot, "alice")); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("jail dir: %v %v", st, err)
	}
	for _, c := range []string{`systemctl enable --now srv-hostrix\x2dsftp-alice-home.mount`, "usermod -aG hostrix-sftp alice", "gpasswd -d alice hostrix-shell"} {
		if s.f.called(c) != 1 {
			t.Errorf("missing %q in %v", c, s.f.calls)
		}
	}
	if s.f.called("usermod -aG hostrix-shell alice") != 0 {
		t.Error("shell group granted without shell access")
	}
	// jailed shell adds the shell group
	if _, err := s.call(t, sshSync, aliceA, proto.SSHSyncArgs{Owner: alice, Keys: []string{edPub(t)}, Shell: "jailed"}); err != nil {
		t.Fatal(err)
	}
	if s.f.called("usermod -aG hostrix-shell alice") != 1 {
		t.Errorf("shell group: %v", s.f.calls)
	}
	// no keys: everything is revoked
	if _, err := s.call(t, sshSync, aliceA, proto.SSHSyncArgs{Owner: alice, Shell: "none"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.Paths.SSHKeysDir, "alice")); !os.IsNotExist(err) {
		t.Error("keys file not removed")
	}
	if _, err := os.Stat(filepath.Join(s.Paths.SystemdDir, `srv-hostrix\x2dsftp-alice-home.mount`)); !os.IsNotExist(err) {
		t.Error("mount unit not removed")
	}
	if s.f.called("systemctl disable --now srv-hostrix") != 1 || s.f.called("gpasswd -d alice hostrix-sftp") != 1 {
		t.Errorf("revocation: %v", s.f.calls)
	}
}

func TestSSHSyncRejects(t *testing.T) {
	s := newSvc(t)
	for name, a := range map[string]proto.SSHSyncArgs{
		"key option":    {Owner: alice, Keys: []string{`command="/bin/sh" ` + edPub(t)}, Shell: "none"},
		"garbage key":   {Owner: alice, Keys: []string{"nope"}, Shell: "none"},
		"two lines":     {Owner: alice, Keys: []string{edPub(t) + "\n" + edPub(t)}, Shell: "none"},
		"bad shell":     {Owner: alice, Keys: []string{edPub(t)}, Shell: "full"},
		"other account": {Owner: bobby, Keys: []string{edPub(t)}, Shell: "none"},
	} {
		if _, err := s.call(t, sshSync, aliceA, a); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := os.Stat(s.Paths.SSHKeysDir); err == nil {
		if ents, _ := os.ReadDir(s.Paths.SSHKeysDir); len(ents) != 0 {
			t.Errorf("invalid input wrote keys: %v", ents)
		}
	}
	if s.f.called("usermod") != 0 {
		t.Error("groups changed for invalid input")
	}
}

func TestAccountDeleteCleansServices(t *testing.T) {
	s := newSvc(t)
	_, _ = s.call(t, sshSync, aliceA, proto.SSHSyncArgs{Owner: alice, Keys: []string{edPub(t)}, Shell: "jailed"})
	_, _ = s.call(t, ftpSync, aliceA, proto.FTPSyncArgs{Owner: alice, Accounts: []proto.FTPAccount{{Username: "alice_ftp", Hash: bhash, HomeSubdir: "public_html"}}})
	admin := proto.Actor{Username: "boss", Role: "admin"}
	if _, err := s.call(t, accountDelete, admin, proto.AccountDeleteArgs{Username: "alice", UID: 10000}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.Paths.SSHKeysDir, "alice")); !os.IsNotExist(err) {
		t.Error("SSH keys survived account deletion")
	}
	if got := readFile(t, s.Paths.FTPPasswd); strings.Contains(got, "alice_ftp") {
		t.Error("FTP entry survived account deletion")
	}
	if s.f.called("gpasswd -d alice hostrix-sftp") == 0 {
		t.Error("group membership not revoked")
	}
}
