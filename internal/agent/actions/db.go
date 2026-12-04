//go:build linux

package actions

import (
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/mdb"
	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/dbspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

// SQLClient is how the agent talks to MariaDB (a fake in tests).
type SQLClient interface {
	Exec(ctx context.Context, stmt string) error
	Query(ctx context.Context, stmt string) ([][]string, error)
	Import(ctx context.Context, user, pass, db string, r io.Reader) (mdb.ImportResult, error)
}

const (
	ssoTokenTTL   = 60 * time.Second
	ssoSessionTTL = 2 * time.Hour
	maxImportSize = 2 << 30
)

func qi(name string) string { return "`" + name + "`" } // name must already have passed dbspec

func ql(s string) string { return "'" + s + "'" } // s must already have passed a grammar (hash, host, user, token)

func (e *Env) dbOwner(ctx context.Context, o proto.Owner) error { return e.requireOwner(ctx, o) }

func uniqueHosts(hosts []string) ([]string, error) {
	if len(hosts) == 0 || len(hosts) > 20 {
		return nil, fmt.Errorf("%w: 1-20 hosts required", validate.ErrInvalid)
	}
	seen := map[string]bool{}
	var out []string
	for _, h := range hosts {
		if err := dbspec.Host(h); err != nil {
			return nil, err
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (e *Env) userHosts(ctx context.Context, user string) (map[string]bool, error) {
	rows, err := e.SQL.Query(ctx, "SELECT Host FROM mysql.user WHERE User="+ql(user))
	if err != nil {
		return nil, err
	}
	m := map[string]bool{}
	for _, r := range rows {
		m[r[0]] = true
	}
	return m, nil
}

func dbCreate(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DBNameArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.dbOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	name, err := dbspec.Prefixed(a.Owner.Username, a.Name)
	if err != nil {
		return nil, err
	}
	defer e.Locks.Lock("mariadb")()
	if err := e.SQL.Exec(ctx, "CREATE DATABASE IF NOT EXISTS "+qi(name)+" CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"); err != nil {
		return nil, err
	}
	return proto.ActionResult{}, nil
}

func dbDrop(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DBNameArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.dbOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	name, err := dbspec.Prefixed(a.Owner.Username, a.Name)
	if err != nil {
		return nil, err
	}
	defer e.Locks.Lock("mariadb")()
	if err := e.SQL.Exec(ctx, "DROP DATABASE IF EXISTS "+qi(name)); err != nil {
		return nil, err
	}
	return proto.ActionResult{}, nil
}

func dbUserApply(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DBUserApplyArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.dbOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	user, err := dbspec.Prefixed(a.Owner.Username, a.Name)
	if err != nil {
		return nil, err
	}
	if err := dbspec.Hash(a.Hash); err != nil {
		return nil, err
	}
	hosts, err := uniqueHosts(a.Hosts)
	if err != nil {
		return nil, err
	}
	if a.MaxConns == 0 {
		a.MaxConns = 25
	}
	if err := validate.IntRange("max_conns", int64(a.MaxConns), 1, 500); err != nil {
		return nil, err
	}
	defer e.Locks.Lock("mariadb")()
	existing, err := e.userHosts(ctx, user)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, h := range hosts {
		want[h] = true
		who := ql(user) + "@" + ql(h)
		if err := e.SQL.Exec(ctx, "CREATE USER IF NOT EXISTS "+who+" IDENTIFIED BY PASSWORD "+ql(a.Hash)); err != nil {
			return nil, err
		}
		if err := e.SQL.Exec(ctx, fmt.Sprintf("ALTER USER %s IDENTIFIED BY PASSWORD %s WITH MAX_USER_CONNECTIONS %d", who, ql(a.Hash), a.MaxConns)); err != nil {
			return nil, err
		}
	}
	for h := range existing {
		if !want[h] {
			if err := e.SQL.Exec(ctx, "DROP USER IF EXISTS "+ql(user)+"@"+ql(h)); err != nil {
				return nil, err
			}
		}
	}
	return proto.ActionResult{}, nil
}

func dbUserDrop(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DBNameArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.dbOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	user, err := dbspec.Prefixed(a.Owner.Username, a.Name)
	if err != nil {
		return nil, err
	}
	defer e.Locks.Lock("mariadb")()
	hosts, err := e.userHosts(ctx, user)
	if err != nil {
		return nil, err
	}
	for h := range hosts {
		if err := e.SQL.Exec(ctx, "DROP USER IF EXISTS "+ql(user)+"@"+ql(h)); err != nil {
			return nil, err
		}
	}
	return proto.ActionResult{}, nil
}

// dbGrants sets the user's exact privilege set. Database names are escaped so "_" is literal.
func dbGrants(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DBGrantsArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.dbOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	user, err := dbspec.Prefixed(a.Owner.Username, a.User)
	if err != nil {
		return nil, err
	}
	hosts, err := uniqueHosts(a.Hosts)
	if err != nil {
		return nil, err
	}
	type grant struct{ db, privs string }
	var grants []grant
	seenDB := map[string]bool{}
	if len(a.Grants) > 200 {
		return nil, fmt.Errorf("%w: too many grants", validate.ErrInvalid)
	}
	for _, g := range a.Grants {
		db, err := dbspec.Prefixed(a.Owner.Username, g.Database)
		if err != nil {
			return nil, err
		}
		if seenDB[db] {
			return nil, fmt.Errorf("%w: duplicate grant for %s", validate.ErrInvalid, db)
		}
		seenDB[db] = true
		if len(g.Privileges) == 0 {
			continue
		}
		var privs []string
		all := false
		for _, p := range g.Privileges {
			kw, err := dbspec.Privilege(p)
			if err != nil {
				return nil, err
			}
			if kw == "ALL PRIVILEGES" {
				all = true
			}
			privs = append(privs, kw)
		}
		if all {
			privs = []string{"ALL PRIVILEGES"}
		}
		sort.Strings(privs)
		grants = append(grants, grant{db, strings.Join(privs, ", ")})
	}
	defer e.Locks.Lock("mariadb")()
	existing, err := e.userHosts(ctx, user)
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		if !existing[h] {
			return nil, perr(proto.CodeNotFound, "database user %s@%s does not exist; apply the user first", user, h)
		}
		who := ql(user) + "@" + ql(h)
		if err := e.SQL.Exec(ctx, "REVOKE ALL PRIVILEGES, GRANT OPTION FROM "+who); err != nil {
			return nil, err
		}
		for _, g := range grants {
			if err := e.SQL.Exec(ctx, "GRANT "+g.privs+" ON "+qi(dbspec.EscapeGrantDB(g.db))+".* TO "+who); err != nil {
				return nil, err
			}
		}
	}
	return proto.ActionResult{}, nil
}

func dbStats(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DBStatsArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.dbOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	if len(a.Names) == 0 {
		return proto.DBStatsResult{Sizes: map[string]int64{}, Tables: map[string]int64{}}, nil
	}
	if len(a.Names) > 500 {
		return nil, fmt.Errorf("%w: too many databases", validate.ErrInvalid)
	}
	var in []string
	res := proto.DBStatsResult{Sizes: map[string]int64{}, Tables: map[string]int64{}}
	for _, n := range a.Names {
		name, err := dbspec.Prefixed(a.Owner.Username, n)
		if err != nil {
			return nil, err
		}
		in = append(in, ql(name))
		res.Sizes[name] = 0
	}
	rows, err := e.SQL.Query(ctx, "SELECT table_schema, COALESCE(SUM(data_length+index_length),0), COUNT(*) FROM information_schema.tables WHERE table_schema IN ("+
		strings.Join(in, ",")+") GROUP BY table_schema")
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		var n int64
		_, _ = fmt.Sscan(r[1], &n)
		res.Sizes[r[0]] = n
		if len(r) > 2 {
			res.Tables[r[0]] = number(r[2])
		}
	}
	return res, nil
}

func number(s string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// dbDetails reads facts about one database (and the server) from information_schema.
func dbDetails(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DBDetailsArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.dbOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	var res proto.DBDetailsResult
	first := func(query string, columns int) ([]string, error) {
		rows, err := e.SQL.Query(ctx, query)
		if err != nil || len(rows) == 0 || len(rows[0]) < columns {
			return nil, err
		}
		return rows[0], nil
	}
	r, err := first("SELECT VERSION(), @@sql_mode, @@socket", 3)
	if err != nil {
		return nil, err
	}
	if r != nil {
		res.Version, res.SQLMode, res.Socket = r[0], r[1], r[2]
	}
	if a.Name == "" {
		return res, nil
	}
	name, err := dbspec.Prefixed(a.Owner.Username, a.Name) // the grammar makes the literal below safe
	if err != nil {
		return nil, err
	}
	if r, err = first("SELECT default_character_set_name, default_collation_name FROM information_schema.schemata WHERE schema_name="+ql(name), 2); err != nil {
		return nil, err
	} else if r != nil {
		res.Charset, res.Collation = r[0], r[1]
	}
	if r, err = first("SELECT COALESCE(SUM(table_type<>'VIEW'),0), COALESCE(SUM(table_type='VIEW'),0), COALESCE(SUM(data_length+index_length),0) FROM information_schema.tables WHERE table_schema="+ql(name), 3); err != nil {
		return nil, err
	} else if r != nil {
		res.Tables, res.Views, res.Size = number(r[0]), number(r[1]), number(r[2])
	}
	for _, c := range []struct {
		table, column string
		into          *int64
	}{{"events", "event_schema", &res.Events}, {"triggers", "trigger_schema", &res.Triggers}, {"routines", "routine_schema", &res.Routines}} {
		if r, err = first("SELECT COUNT(*) FROM information_schema."+c.table+" WHERE "+c.column+"="+ql(name), 1); err != nil {
			return nil, err
		} else if r != nil {
			*c.into = number(r[0])
		}
	}
	return res, nil
}

var maintainFlags = map[string]string{"optimize": "--optimize", "repair": "--repair", "analyze": "--analyze", "check": "--check"}

func dbMaintain(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DBMaintainArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.dbOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	name, err := dbspec.Prefixed(a.Owner.Username, a.Name)
	if err != nil {
		return nil, err
	}
	flag, ok := maintainFlags[a.Op]
	if !ok {
		return nil, fmt.Errorf("%w: op must be optimize, repair, analyze or check", validate.ErrInvalid)
	}
	defer e.Locks.Lock("mariadb")()
	res, err := e.Run.Run(ctx, execx.Cmd{Bin: "mariadb-check", Args: []string{flag, name}, Timeout: 100 * time.Second})
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("mariadb-check failed: %s", strings.TrimSpace(res.Stderr))
	}
	out := res.Stdout
	if len(out) > 8<<10 {
		out = out[:8<<10] + "\n…"
	}
	return proto.DBMaintainResult{Output: out}, nil
}

// ---- safe access to files in a tenant's home (descriptor based, symlink-proof) ----

func openHomeDir(home string) (int, error) {
	return unix.Open(home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

// openBeneath opens rel strictly inside dirfd: no symlinks, no "..", no magic links (openat2).
func openBeneath(dirfd int, rel string, flags int, mode uint64) (int, error) {
	return unix.Openat2(dirfd, rel, &unix.OpenHow{Flags: uint64(flags) | unix.O_CLOEXEC, Mode: mode, //nolint:gosec // G115: open flags are non-negative constants
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
}

// ensureSubdir creates (if needed) and opens a direct child directory of dirfd, owned by the tenant.
func (e *Env) ensureSubdir(dirfd int, name string, uid, gid int) (int, error) {
	if err := unix.Mkdirat(dirfd, name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return -1, err
	}
	fd, err := openBeneath(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return -1, fmt.Errorf("%s is not a plain directory inside your home: %w", name, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if int(st.Uid) != uid && st.Uid != 0 {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("%s is not owned by the account", name)
	}
	if st.Uid == 0 { // freshly created by the root agent
		if err := unix.Fchown(fd, uid, gid); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
	}
	return fd, nil
}

func dbDump(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DBDumpArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.dbOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	name, err := dbspec.Prefixed(a.Owner.Username, a.Name)
	if err != nil {
		return nil, err
	}
	home, err := openHomeDir(e.home(a.Owner.Username))
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(home) }()
	uid, gid := int(a.Owner.UID), int(a.Owner.GID)
	d1, err := e.ensureSubdir(home, "backups", uid, gid)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(d1) }()
	d2, err := e.ensureSubdir(d1, "mysql", uid, gid)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(d2) }()

	ext := ".sql.gz"
	if a.Plain {
		ext = ".sql"
	}
	fname := fmt.Sprintf("%s-%s%s", name, time.Now().UTC().Format("20060102-150405"), ext)
	fd, err := unix.Openat(d2, fname, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), fname)
	defer func() { _ = f.Close() }()
	if err := f.Chown(uid, gid); err != nil {
		return nil, err
	}
	var out io.Writer = f
	finish := func() error { return nil }
	if !a.Plain {
		gz := gzip.NewWriter(f)
		out, finish = gz, gz.Close
	}
	res, err := e.Run.Run(ctx, execx.Cmd{Bin: "mariadb-dump", Timeout: 105 * time.Second, Stdout: out,
		Args: []string{"--single-transaction", "--routines", "--events", "--triggers", "--skip-lock-tables", "--default-character-set=utf8mb4", name}})
	cerr := finish()
	if err == nil && res.Code != 0 {
		err = fmt.Errorf("mariadb-dump failed: %s", strings.TrimSpace(res.Stderr))
	}
	if err == nil {
		err = cerr
	}
	if err != nil {
		_ = unix.Unlinkat(d2, fname, 0)
		return nil, err
	}
	st, _ := f.Stat()
	return proto.DBFileResult{Path: "backups/mysql/" + fname, Size: st.Size()}, nil
}

func dbImport(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DBImportArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.dbOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	name, err := dbspec.Prefixed(a.Owner.Username, a.Name)
	if err != nil {
		return nil, err
	}
	rel, err := validate.RelPath(a.Path)
	if err != nil {
		return nil, err
	}
	lower := strings.ToLower(rel)
	if !strings.HasSuffix(lower, ".sql") && !strings.HasSuffix(lower, ".sql.gz") {
		return nil, fmt.Errorf("%w: only .sql and .sql.gz files can be imported", validate.ErrInvalid)
	}
	home, err := openHomeDir(e.home(a.Owner.Username))
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(home) }()
	fd, err := openBeneath(home, rel, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, perr(proto.CodeNotFound, "cannot open %s inside your home (no symlinks allowed)", rel)
	}
	f := os.NewFile(uintptr(fd), rel)
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || int64(st.Size) > maxImportSize || int(st.Uid) != int(a.Owner.UID) {
		return nil, fmt.Errorf("%w: not a regular file owned by you, or larger than %d MB", validate.ErrInvalid, maxImportSize>>20)
	}
	var src io.Reader = f
	if strings.HasSuffix(lower, ".gz") {
		gr, err := gzip.NewReader(f)
		if err != nil {
			return nil, fmt.Errorf("%w: not a valid gzip file", validate.ErrInvalid)
		}
		defer func() { _ = gr.Close() }()
		src = io.LimitReader(gr, 8<<30) // cap decompressed size
	}

	defer e.Locks.Lock("mariadb")()
	// run as a throw-away user that can touch ONLY this database (no GRANT, no other schemas, no FILE)
	tmpUser, tmpPass, cleanup, err := e.tempDBUser(ctx, []string{name}, 2)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	res, err := e.SQL.Import(ctx, tmpUser, tmpPass, name, src)
	if err != nil {
		return nil, perr(proto.CodeInvalid, "import stopped: %s", strings.ReplaceAll(err.Error(), tmpUser, "importer"))
	}
	return proto.DBMaintainResult{Output: fmt.Sprintf("%d statements executed", res.Statements)}, nil
}

// tempDBUser creates a short-lived database user with ALL on the given databases only.
func (e *Env) tempDBUser(ctx context.Context, dbs []string, maxConns int) (user, pass string, cleanup func(), err error) {
	user = "hxtmp_" + hex.EncodeToString(crypto.RandomBytes(6))
	pass = crypto.RandomToken(24)
	who := ql(user) + "@" + ql("localhost")
	if err = e.SQL.Exec(ctx, fmt.Sprintf("CREATE USER %s IDENTIFIED BY %s WITH MAX_USER_CONNECTIONS %d", who, ql(pass), maxConns)); err != nil {
		return
	}
	cleanup = func() { _ = e.SQL.Exec(context.Background(), "DROP USER IF EXISTS "+who) }
	for _, d := range dbs {
		if err = e.SQL.Exec(ctx, "GRANT ALL PRIVILEGES ON "+qi(dbspec.EscapeGrantDB(d))+".* TO "+who); err != nil {
			cleanup()
			return
		}
	}
	return
}

// ---- phpMyAdmin single sign-on ----

type ssoToken struct {
	User string `json:"user"`
	Pass string `json:"pass"`
	Exp  int64  `json:"exp"`
}

func (e *Env) ssoDir() string { return filepath.Join(e.Paths.PMADir, "sso") }

func (e *Env) ssoRegistry() string { return filepath.Join(e.Paths.PMADir, "sso-users.json") }

func (e *Env) loadSSOUsers() map[string]int64 {
	m := map[string]int64{}
	if b, err := os.ReadFile(e.ssoRegistry()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (e *Env) saveSSOUsers(m map[string]int64) error {
	b, _ := json.Marshal(m)
	return txn.WriteFileAtomic(e.ssoRegistry(), b, 0o600)
}

// dbSSO prepares a one-time sign-in for phpMyAdmin: a temporary DB user limited to the account's
// databases, and a single-use token file that only the phpMyAdmin pool can read.
func dbSSO(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DBSSOArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.dbOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	if len(a.Databases) == 0 || len(a.Databases) > 200 {
		return nil, fmt.Errorf("%w: 1-200 databases required", validate.ErrInvalid)
	}
	var dbs []string
	for _, d := range a.Databases {
		n, err := dbspec.Prefixed(a.Owner.Username, d)
		if err != nil {
			return nil, err
		}
		dbs = append(dbs, n)
	}
	pma, err := e.lookup(ctx, e.Paths.PMAUser)
	if err != nil {
		return nil, err
	}
	if pma == nil {
		return nil, perr(proto.CodeNotFound, "phpMyAdmin is not installed on this server")
	}
	defer e.Locks.Lock("mariadb")()
	user, pass, cleanup, err := e.tempDBUser(ctx, dbs, 6)
	if err != nil {
		return nil, err
	}
	token := crypto.RandomToken(32)
	body, _ := json.Marshal(ssoToken{User: user, Pass: pass, Exp: time.Now().Add(ssoTokenTTL).Unix()}) //nolint:gosec // G117: one-time login token, written with mode 0600
	if err := os.MkdirAll(e.ssoDir(), 0o700); err != nil {
		cleanup()
		return nil, err
	}
	_ = os.Chown(e.ssoDir(), int(pma.UID), int(pma.GID))
	p := filepath.Join(e.ssoDir(), token)
	if err := txn.WriteFileAtomic(p, body, 0o600); err != nil {
		cleanup()
		return nil, err
	}
	if err := e.Chown(p, int(pma.UID), int(pma.GID)); err != nil {
		_ = os.Remove(p)
		cleanup()
		return nil, err
	}
	users := e.loadSSOUsers()
	users[user] = time.Now().Add(ssoSessionTTL).Unix()
	if err := e.saveSSOUsers(users); err != nil {
		_ = os.Remove(p)
		cleanup()
		return nil, err
	}
	return proto.DBSSOResult{Token: token, ExpiresIn: int(ssoTokenTTL.Seconds())}, nil
}

// ReapSSO removes expired token files and drops temporary users whose session window has passed.
// Called every minute by the server and once at start-up.
func (e *Env) ReapSSO(ctx context.Context) {
	now := time.Now().Unix()
	if ents, err := os.ReadDir(e.ssoDir()); err == nil {
		for _, en := range ents {
			p := filepath.Join(e.ssoDir(), en.Name())
			if b, err := os.ReadFile(p); err != nil {
				continue
			} else {
				var t ssoToken
				if json.Unmarshal(b, &t) != nil || t.Exp < now {
					_ = os.Remove(p)
				}
			}
		}
	}
	unlock := e.Locks.Lock("mariadb")
	defer unlock()
	users := e.loadSSOUsers()
	changed := false
	for u, exp := range users {
		if exp < now {
			if err := e.SQL.Exec(ctx, "DROP USER IF EXISTS "+ql(u)+"@"+ql("localhost")); err == nil {
				delete(users, u)
				changed = true
			}
		}
	}
	if changed {
		_ = e.saveSSOUsers(users)
	}
}

// ---- remote access ----

const remoteConf = "# Managed by Hostrix: remote MariaDB access (per-user host whitelists still apply).\n[mysqld]\nbind-address = 0.0.0.0\n"

func dbRemote(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.DBRemoteArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	path := filepath.Join(e.Paths.MariaDBConfDir, "99-hostrix-remote.cnf")
	defer e.Locks.Lock("mariadb")()
	tx := &txn.Tx{}
	if a.Enable {
		if err := os.MkdirAll(e.Paths.MariaDBConfDir, 0o755); err != nil {
			return nil, err
		}
		if err := txn.WriteFileTx(tx, path, []byte(remoteConf), 0o644); err != nil {
			return nil, err
		}
	} else if err := txn.RemoveFileTx(tx, path); err != nil {
		return nil, err
	}
	unit, _ := e.Plat.Unit("mariadb")
	if _, err := e.run(ctx, "systemctl", "restart", unit); err != nil {
		_ = tx.Rollback()
		_, _ = e.run(ctx, "systemctl", "restart", unit)
		return nil, err
	}
	return proto.ActionResult{}, nil
}
