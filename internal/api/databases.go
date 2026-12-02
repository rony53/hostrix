package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/dbspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

// dbHosts lists the MariaDB host patterns an account's database users may connect from.
func (s *Server) dbHosts(ctx context.Context, userID int64) ([]string, error) {
	hosts := []string{"localhost"}
	remote, err := s.Store.ListRemoteHosts(ctx, userID)
	if err != nil {
		return nil, err
	}
	for _, c := range remote {
		h, err := dbspec.HostFromCIDR(c)
		if err != nil {
			continue // stored values were validated on input; skip anything that no longer converts
		}
		hosts = append(hosts, h)
	}
	return hosts, nil
}

// syncDBUser applies a database user (hash + hosts) and its exact privilege set to MariaDB.
func (s *Server) syncDBUser(ctx context.Context, p *principal, o *store.User, u *store.DBUser) error {
	hosts, err := s.dbHosts(ctx, o.ID)
	if err != nil {
		return err
	}
	if err := s.Agent.Call(ctx, proto.ActDBUserApply, p.actor(), proto.DBUserApplyArgs{Owner: owner(o), Name: u.Name, Hash: u.PasswordHash, Hosts: hosts, MaxConns: u.MaxConns}, nil); err != nil {
		return err
	}
	grants := make([]proto.DBGrant, 0, len(u.Grants))
	for _, g := range u.Grants {
		grants = append(grants, proto.DBGrant{Database: g.Database, Privileges: g.Privileges})
	}
	return s.Agent.Call(ctx, proto.ActDBGrants, p.actor(), proto.DBGrantsArgs{Owner: owner(o), User: u.Name, Hosts: hosts, Grants: grants}, nil)
}

func (rt *router) dbList(w http.ResponseWriter, r *http.Request, p *principal) {
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	ctx := r.Context()
	dbs, err := rt.s.Store.ListDatabases(ctx, o.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	tables := map[string]int64{}
	if len(dbs) > 0 { // refresh sizes (best effort: stale sizes are better than an error)
		names := make([]string, len(dbs))
		for i, d := range dbs {
			names[i] = d.Name
		}
		var st proto.DBStatsResult
		if err := rt.s.Agent.Call(ctx, proto.ActDBStats, p.actor(), proto.DBStatsArgs{Owner: owner(o), Names: names}, &st); err == nil {
			rt.s.Store.SetDatabaseSizes(ctx, st.Sizes)
			if st.Tables != nil {
				tables = st.Tables
			}
			for _, d := range dbs {
				if v, ok := st.Sizes[d.Name]; ok {
					d.SizeBytes = v
				}
			}
		}
	}
	users, err := rt.s.Store.ListDBUsers(ctx, o.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	remote, _ := rt.s.Store.ListRemoteHosts(ctx, o.ID)
	privs := dbspec.PrivilegeNames()
	sort.Strings(privs)
	if dbs == nil {
		dbs = []*store.Database{}
	}
	if users == nil {
		users = []*store.DBUser{}
	}
	var server proto.DBDetailsResult // best effort: the list is useful without it
	_ = rt.s.Agent.Call(ctx, proto.ActDBDetails, p.actor(), proto.DBDetailsArgs{Owner: owner(o)}, &server)
	var limit int64 // 0 = unlimited
	if o.PackageID != nil {
		if pkg, err := rt.s.Store.GetPackage(ctx, *o.PackageID); err == nil {
			limit = pkg.MaxDatabases
		}
	}
	writeJSON(w, 200, map[string]any{"databases": dbs, "users": users, "remote_hosts": remote, "privileges": privs,
		"tables": tables, "max_databases": limit,
		"server": map[string]string{"version": server.Version, "sql_mode": server.SQLMode, "socket": server.Socket},
		"prefix": o.Username + "_", "remote_enabled": rt.s.Store.GetSetting(ctx, "db.remote_enabled", "0") == "1"})
}

// fullName accepts "shop" or "alice_shop" and returns the validated full name.
func fullName(account, in string) (string, error) {
	if !strings.HasPrefix(in, account+"_") {
		in = account + "_" + in
	}
	return dbspec.Prefixed(account, in)
}

func (rt *router) dbCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	name, err := fullName(o.Username, req.Name)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if o.PackageID != nil {
		if pkg, err := s.Store.GetPackage(ctx, *o.PackageID); err == nil && pkg.MaxDatabases > 0 {
			if n, _ := s.Store.CountRows(ctx, "db_databases", o.ID); int64(n) >= pkg.MaxDatabases {
				writeProblem(w, 403, "quota_exceeded", "Quota exceeded", fmt.Sprintf("your package allows %d databases", pkg.MaxDatabases), nil)
				return
			}
		}
	}
	d, err := s.Store.CreateDatabase(ctx, o.ID, name)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.Agent.Call(ctx, proto.ActDBCreate, p.actor(), proto.DBNameArgs{Owner: owner(o), Name: name}, nil); err != nil {
		_ = s.Store.DeleteDatabase(ctx, d.ID)
		s.auditLog(r, p, "db.create", "database", name, "error", map[string]any{"error": err.Error()})
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "db.create", "database", name, "success", nil)
	writeJSON(w, 201, map[string]any{"database": d})
}

func (rt *router) loadDB(w http.ResponseWriter, r *http.Request, p *principal) (*store.Database, *store.User) {
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	d, err := rt.s.Store.GetDatabase(r.Context(), id)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	o, err := rt.s.Store.GetUser(r.Context(), d.UserID)
	if err != nil || !rt.can(w, r, p, auth.AccountView, o) {
		if err != nil {
			rt.s.fail(w, r, err, false)
		}
		return nil, nil
	}
	return d, o
}

func (rt *router) dbGet(w http.ResponseWriter, r *http.Request, p *principal) {
	d, o := rt.loadDB(w, r, p)
	if d == nil {
		return
	}
	var out proto.DBDetailsResult
	if err := rt.s.Agent.Call(r.Context(), proto.ActDBDetails, p.actor(), proto.DBDetailsArgs{Owner: owner(o), Name: d.Name}, &out); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	writeJSON(w, 200, map[string]any{"database": d, "details": out})
}

func (rt *router) dbDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	d, o := rt.loadDB(w, r, p)
	if d == nil {
		return
	}
	if err := rt.s.Agent.Call(r.Context(), proto.ActDBDrop, p.actor(), proto.DBNameArgs{Owner: owner(o), Name: d.Name}, nil); err != nil {
		rt.s.auditLog(r, p, "db.drop", "database", d.Name, "error", map[string]any{"error": err.Error()})
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	if err := rt.s.Store.DeleteDatabase(r.Context(), d.ID); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.s.auditLog(r, p, "db.drop", "database", d.Name, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (rt *router) dbMaintain(op string) authedFn {
	return func(w http.ResponseWriter, r *http.Request, p *principal) {
		d, o := rt.loadDB(w, r, p)
		if d == nil {
			return
		}
		var out proto.DBMaintainResult
		if err := rt.s.Agent.Call(r.Context(), proto.ActDBMaintain, p.actor(), proto.DBMaintainArgs{Owner: owner(o), Name: d.Name, Op: op}, &out); err != nil {
			rt.s.fail(w, r, err, p.User.Role == "admin")
			return
		}
		writeJSON(w, 200, map[string]any{"output": out.Output})
	}
}

func (rt *router) dbExport(w http.ResponseWriter, r *http.Request, p *principal) {
	d, o := rt.loadDB(w, r, p)
	if d == nil {
		return
	}
	var out proto.DBFileResult
	if err := rt.s.Agent.Call(r.Context(), proto.ActDBDump, p.actor(), proto.DBDumpArgs{Owner: owner(o), Name: d.Name, Plain: r.URL.Query().Get("format") == "sql"}, &out); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	rt.s.auditLog(r, p, "db.export", "database", d.Name, "success", nil)
	writeJSON(w, 200, map[string]any{"path": out.Path, "size": out.Size, "note": "the file is in your home directory; download it from the file manager"})
}

func (rt *router) dbImport(w http.ResponseWriter, r *http.Request, p *principal) {
	d, o := rt.loadDB(w, r, p)
	if d == nil {
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	var out proto.DBMaintainResult
	if err := rt.s.Agent.Call(r.Context(), proto.ActDBImport, p.actor(), proto.DBImportArgs{Owner: owner(o), Name: d.Name, Path: req.Path}, &out); err != nil {
		rt.s.auditLog(r, p, "db.import", "database", d.Name, "error", map[string]any{"path": req.Path})
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	rt.s.auditLog(r, p, "db.import", "database", d.Name, "success", map[string]any{"path": req.Path})
	writeJSON(w, 200, map[string]any{"result": out.Output})
}

// ---- database users ----

func (rt *router) dbUserCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	var req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	name, err := fullName(o.Username, req.Name)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := validate.Password(req.Password); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if n, _ := s.Store.CountRows(ctx, "db_users", o.ID); n >= 50 {
		writeProblem(w, 403, "quota_exceeded", "Quota exceeded", "at most 50 database users per account", nil)
		return
	}
	u, err := s.Store.CreateDBUser(ctx, o.ID, name, dbspec.NativeHash(req.Password), 25)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncDBUser(ctx, p, o, u); err != nil {
		_ = s.Store.DeleteDBUser(ctx, u.ID)
		_ = s.Agent.Call(ctx, proto.ActDBUserDrop, p.actor(), proto.DBNameArgs{Owner: owner(o), Name: name}, nil) // undo partial work
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "dbuser.create", "db_user", name, "success", nil)
	writeJSON(w, 201, map[string]any{"user": u})
}

func (rt *router) loadDBUser(w http.ResponseWriter, r *http.Request, p *principal) (*store.DBUser, *store.User) {
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	u, err := rt.s.Store.GetDBUser(r.Context(), id)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	o, err := rt.s.Store.GetUser(r.Context(), u.UserID)
	if err != nil || !rt.can(w, r, p, auth.AccountView, o) {
		if err != nil {
			rt.s.fail(w, r, err, false)
		}
		return nil, nil
	}
	return u, o
}

func (rt *router) dbUserPatch(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	u, o := rt.loadDBUser(w, r, p)
	if u == nil {
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := validate.Password(req.Password); err != nil {
		s.fail(w, r, err, false)
		return
	}
	old := u.PasswordHash
	u.PasswordHash = dbspec.NativeHash(req.Password)
	if err := s.Store.SetDBUserHash(r.Context(), u.ID, u.PasswordHash); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncDBUser(r.Context(), p, o, u); err != nil {
		_ = s.Store.SetDBUserHash(r.Context(), u.ID, old)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "dbuser.password", "db_user", u.Name, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (rt *router) dbUserDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	u, o := rt.loadDBUser(w, r, p)
	if u == nil {
		return
	}
	if err := rt.s.Agent.Call(r.Context(), proto.ActDBUserDrop, p.actor(), proto.DBNameArgs{Owner: owner(o), Name: u.Name}, nil); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	if err := rt.s.Store.DeleteDBUser(r.Context(), u.ID); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.s.auditLog(r, p, "dbuser.drop", "db_user", u.Name, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (rt *router) dbGrantsPut(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	u, o := rt.loadDBUser(w, r, p)
	if u == nil {
		return
	}
	var req struct {
		Grants []struct {
			DatabaseID int64    `json:"database_id"`
			Privileges []string `json:"privileges"`
		} `json:"grants"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	next := map[int64][]string{}
	var rows []store.DBGrantRow
	for _, g := range req.Grants {
		d, err := s.Store.GetDatabase(ctx, g.DatabaseID)
		if err != nil || d.UserID != o.ID {
			s.fail(w, r, fmt.Errorf("%w: unknown database_id %d", validate.ErrInvalid, g.DatabaseID), false)
			return
		}
		var privs []string
		for _, pv := range g.Privileges {
			kw, err := dbspec.Privilege(pv)
			if err != nil {
				s.fail(w, r, err, false)
				return
			}
			if kw == "ALL PRIVILEGES" {
				privs = []string{"ALL"}
				break
			}
			privs = append(privs, strings.ToUpper(strings.TrimSpace(pv)))
		}
		if len(privs) == 0 {
			continue
		}
		next[d.ID] = privs
		rows = append(rows, store.DBGrantRow{DatabaseID: d.ID, Database: d.Name, Privileges: privs})
	}
	prev := u.Grants
	prevMap := map[int64][]string{}
	for _, g := range prev {
		prevMap[g.DatabaseID] = g.Privileges
	}
	if err := s.Store.SetGrants(ctx, u.ID, next); err != nil {
		s.fail(w, r, err, false)
		return
	}
	u.Grants = rows
	if err := s.syncDBUser(ctx, p, o, u); err != nil {
		_ = s.Store.SetGrants(ctx, u.ID, prevMap)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "dbuser.grants", "db_user", u.Name, "success", map[string]any{"databases": len(next)})
	nu, _ := s.Store.GetDBUser(ctx, u.ID)
	writeJSON(w, 200, map[string]any{"user": nu})
}

// ---- remote access whitelist ----

func (rt *router) remoteHostAdd(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	var req struct {
		CIDR string `json:"cidr"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if _, err := dbspec.HostFromCIDR(strings.TrimSpace(req.CIDR)); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if n, _ := s.Store.ListRemoteHosts(ctx, o.ID); len(n) >= 15 {
		writeProblem(w, 403, "quota_exceeded", "Quota exceeded", "at most 15 remote hosts", nil)
		return
	}
	cidr := strings.TrimSpace(req.CIDR)
	if err := s.Store.AddRemoteHost(ctx, o.ID, cidr); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.resyncDBUsers(ctx, p, o); err != nil {
		_ = s.Store.DeleteRemoteHost(ctx, o.ID, cidr)
		_ = s.resyncDBUsers(ctx, p, o)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "db.remote.add", "account", idStr(o.ID), "success", map[string]any{"cidr": cidr})
	warn := ""
	if s.Store.GetSetting(ctx, "db.remote_enabled", "0") != "1" {
		warn = "MariaDB currently listens on localhost only; ask your administrator to enable remote access."
	}
	writeJSON(w, 201, map[string]any{"cidr": cidr, "warning": warn})
}

func (rt *router) remoteHostDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	cidr := r.URL.Query().Get("cidr")
	if err := rt.s.Store.DeleteRemoteHost(r.Context(), o.ID, cidr); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if err := rt.s.resyncDBUsers(r.Context(), p, o); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) resyncDBUsers(ctx context.Context, p *principal, o *store.User) error {
	users, err := s.Store.ListDBUsers(ctx, o.ID)
	if err != nil {
		return err
	}
	for _, u := range users {
		if err := s.syncDBUser(ctx, p, o, u); err != nil {
			return err
		}
	}
	return nil
}

// ---- phpMyAdmin single sign-on ----

func (rt *router) dbSSO(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	if p.Session != nil && p.Session.ImpersonatorID != nil {
		writeProblem(w, 403, "impersonation", "Forbidden", "not available while impersonating", nil)
		return
	}
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	dbs, err := s.Store.ListDatabases(ctx, o.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if len(dbs) == 0 {
		s.fail(w, r, fmt.Errorf("%w: create a database first", validate.ErrInvalid), false)
		return
	}
	names := make([]string, len(dbs))
	for i, d := range dbs {
		names[i] = d.Name
	}
	var out proto.DBSSOResult
	if err := s.Agent.Call(ctx, proto.ActDBSSO, p.actor(), proto.DBSSOArgs{Owner: owner(o), Databases: names}, &out); err != nil {
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	port, _ := strconv.Atoi(s.Store.GetSetting(ctx, "pma.port", "2096"))
	s.auditLog(r, p, "db.sso", "account", idStr(o.ID), "success", nil)
	// the token is POSTed by the browser to phpMyAdmin (never put in a URL)
	writeJSON(w, 200, map[string]any{"url": fmt.Sprintf("https://%s/hostrix-signon.php", net.JoinHostPort(host, strconv.Itoa(port))), "token": out.Token, "expires_in": out.ExpiresIn})
}

// ---- MariaDB remote listening (admin) ----

func (rt *router) mariadbRemote(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		Enable bool `json:"enable"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	if err := rt.s.Agent.Call(r.Context(), proto.ActDBRemote, p.actor(), proto.DBRemoteArgs{Enable: req.Enable}, nil); err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	v := "0"
	if req.Enable {
		v = "1"
	}
	_ = rt.s.Store.SetSetting(r.Context(), "db.remote_enabled", v)
	rt.s.auditLog(r, p, "db.remote.server", "server", "mariadb", "success", map[string]any{"enable": req.Enable})
	writeJSON(w, 200, map[string]any{"remote_enabled": req.Enable, "note": "open port 3306 in the firewall for the whitelisted addresses"})
}

// cleanupAccountData removes everything an account owns in MariaDB and PowerDNS before the account is deleted.
func (s *Server) cleanupAccountData(ctx context.Context, p *principal, o *store.User) error {
	if o.UID == nil {
		return nil
	}
	ow := owner(o)
	users, err := s.Store.ListDBUsers(ctx, o.ID)
	if err != nil {
		return err
	}
	for _, u := range users {
		if err := s.Agent.Call(ctx, proto.ActDBUserDrop, p.actor(), proto.DBNameArgs{Owner: ow, Name: u.Name}, nil); err != nil {
			return err
		}
	}
	dbs, err := s.Store.ListDatabases(ctx, o.ID)
	if err != nil {
		return err
	}
	for _, d := range dbs {
		if err := s.Agent.Call(ctx, proto.ActDBDrop, p.actor(), proto.DBNameArgs{Owner: ow, Name: d.Name}, nil); err != nil {
			return err
		}
	}
	zones, err := s.Store.ListZones(ctx, o.ID)
	if err != nil {
		return err
	}
	for _, z := range zones {
		if err := s.Agent.Call(ctx, proto.ActDNSZoneRemove, p.actor(), proto.DNSZoneRemoveArgs{Owner: ow, Name: z.Name}, nil); err != nil {
			return err
		}
	}
	return nil
}
