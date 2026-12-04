package api

// Account backups. A backup is a folder in the customer's own home (backups/sets/<time>) holding
// an archive of the websites and one dump per database. It is assembled entirely from operations
// that already run with the customer's own rights: the file helper (as the tenant uid) and the
// database dump/import actions.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

const (
	backupRoot    = "backups/sets"
	backupTimeout = 280 * time.Second
	maxKeep       = 30
)

// websiteDirs are the home folders a files backup includes, when present.
var websiteDirs = []string{"domains", "public_html"}

type backupScope struct {
	Files     bool     `json:"files"`
	Databases []string `json:"databases"`
}

type backupSchedule struct {
	Frequency string `json:"frequency"` // off | daily | weekly
	Keep      int    `json:"keep"`      // scheduled backups to retain
	Files     bool   `json:"files"`
	Databases bool   `json:"databases"`
	LastRun   string `json:"last_run"`
}

func scheduleKey(userID int64) string { return "backup.schedule." + idStr(userID) }

func (s *Server) backupSchedule(ctx context.Context, userID int64) backupSchedule {
	sch := backupSchedule{Frequency: "off", Keep: 3, Files: true, Databases: true}
	if v := s.Store.GetSetting(ctx, scheduleKey(userID), ""); v != "" {
		_ = json.Unmarshal([]byte(v), &sch)
	}
	return sch
}

func (s *Server) saveSchedule(ctx context.Context, userID int64, sch backupSchedule) error {
	b, err := json.Marshal(sch)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(ctx, scheduleKey(userID), string(b))
}

// lockAccount allows one backup or restore per account at a time.
func (s *Server) lockAccount(userID int64) (release func(), ok bool) {
	if _, busy := s.busy.LoadOrStore(userID, true); busy {
		return nil, false
	}
	return func() { s.busy.Delete(userID) }, true
}

func dumpName(db string) string { return "db-" + db + ".sql.gz" }

// buildBackup writes the backup folder and returns its size.
func (s *Server) buildBackup(ctx context.Context, p *principal, o *store.User, dir string, scope backupScope) (int64, error) {
	if _, err := s.fs(ctx, p, o, proto.FSRequest{Op: "mkdir", Path: dir, Overwrite: true}); err != nil { // Overwrite = create parents
		return 0, fmt.Errorf("create the backup folder: %w", err)
	}
	if scope.Files {
		home, err := s.fs(ctx, p, o, proto.FSRequest{Op: "list", Path: ".", Length: 1000})
		if err != nil {
			return 0, fmt.Errorf("read the home folder: %w", err)
		}
		var paths []string
		for _, want := range websiteDirs {
			for _, e := range home.Entries {
				if e.Name == want && e.Type == "dir" {
					paths = append(paths, want)
				}
			}
		}
		if len(paths) == 0 {
			return 0, errors.New("there are no website folders to back up")
		}
		if _, err := s.fs(ctx, p, o, proto.FSRequest{Op: "archive", Paths: paths, Dest: dir + "/files.tar.gz", Format: "tar.gz"}); err != nil {
			return 0, fmt.Errorf("archive the websites: %w", err)
		}
	}
	for _, name := range scope.Databases {
		var out proto.DBFileResult
		if err := s.Agent.Call(ctx, proto.ActDBDump, p.actor(), proto.DBDumpArgs{Owner: owner(o), Name: name}, &out); err != nil {
			return 0, fmt.Errorf("dump database %s: %w", name, err)
		}
		if _, err := s.fs(ctx, p, o, proto.FSRequest{Op: "move", Path: out.Path, Dest: dir + "/" + dumpName(name)}); err != nil {
			return 0, fmt.Errorf("store the dump of %s: %w", name, err)
		}
	}
	list, err := s.fs(ctx, p, o, proto.FSRequest{Op: "list", Path: dir, Length: 1000})
	if err != nil {
		return 0, fmt.Errorf("measure the backup: %w", err)
	}
	var size int64
	for _, e := range list.Entries {
		size += e.Size
	}
	return size, nil
}

// runBackup performs one backup and records its outcome.
func (s *Server) runBackup(ctx context.Context, p *principal, o *store.User, kind string, files, databases bool) (*store.BackupRun, error) {
	scope := backupScope{Files: files, Databases: []string{}}
	if databases {
		dbs, err := s.Store.ListDatabases(ctx, o.ID)
		if err != nil {
			return nil, err
		}
		for _, d := range dbs {
			scope.Databases = append(scope.Databases, d.Name)
		}
	}
	if !scope.Files && len(scope.Databases) == 0 {
		return nil, fmt.Errorf("%w: there is nothing to back up", validate.ErrInvalid)
	}
	enc, err := json.Marshal(scope)
	if err != nil {
		return nil, err
	}
	dir := backupRoot + "/" + time.Now().UTC().Format("20060102-150405.000")
	dir = strings.ReplaceAll(dir, ".", "-")
	id, err := s.Store.StartBackup(ctx, store.BackupRun{UserID: o.ID, Kind: kind, Scope: string(enc), Dir: dir})
	if err != nil {
		return nil, err
	}
	size, buildErr := s.buildBackup(ctx, p, o, dir, scope)
	// the outcome must be recorded even if the work ran out of time
	done, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	problem := ""
	if buildErr != nil {
		problem = buildErr.Error()
		var pe *proto.Error
		if errors.As(buildErr, &pe) && p.User.Role != "admin" {
			problem, _, _ = strings.Cut(problem, ": ") // keep the step, not the system detail
		}
		_, _ = s.fs(done, p, o, proto.FSRequest{Op: "delete", Paths: []string{dir}, Permanent: true})
	}
	if err := s.Store.FinishBackup(done, id, size, problem); err != nil {
		return nil, err
	}
	run, err := s.Store.GetBackup(done, id)
	if err != nil {
		return nil, err
	}
	return run, buildErr
}

// pruneBackups removes the oldest successful scheduled backups beyond keep. Manual backups are
// never removed automatically.
func (s *Server) pruneBackups(ctx context.Context, p *principal, o *store.User, keep int) {
	runs, err := s.Store.ListBackups(ctx, o.ID)
	if err != nil {
		return
	}
	seen := 0
	for _, r := range runs {
		if r.Kind != "scheduled" || r.Status != "succeeded" {
			continue
		}
		if seen++; seen > keep {
			if err := s.removeBackup(ctx, p, o, r); err != nil {
				s.Log.Warn("could not remove an old backup", "account", o.Username, "err", err)
			}
		}
	}
}

func (s *Server) removeBackup(ctx context.Context, p *principal, o *store.User, r *store.BackupRun) error {
	if path.Dir(r.Dir) != backupRoot {
		return fmt.Errorf("%w: unexpected backup folder", validate.ErrInvalid)
	}
	if r.Status == "succeeded" {
		_, err := s.fs(ctx, p, o, proto.FSRequest{Op: "delete", Paths: []string{r.Dir}, Permanent: true})
		var pe *proto.Error
		if err != nil && (!errors.As(err, &pe) || pe.Code != proto.CodeNotFound) { // already deleted by hand is fine
			return err
		}
	}
	return s.Store.DeleteBackup(ctx, r.ID)
}

// runDueBackups performs every scheduled backup whose time has come.
func (s *Server) runDueBackups(ctx context.Context, admin *store.User, now time.Time) {
	for offset := 0; ; offset += 500 {
		users, err := s.Store.ListUsers(ctx, admin, 500, offset)
		if err != nil {
			s.Log.Warn("scheduled backups: cannot list accounts", "err", err)
			return
		}
		for _, o := range users {
			if o.Role != "user" || o.Status != "active" || o.UID == nil {
				continue
			}
			sch := s.backupSchedule(ctx, o.ID)
			every := map[string]time.Duration{"daily": 24 * time.Hour, "weekly": 7 * 24 * time.Hour}[sch.Frequency]
			if every == 0 || (sch.LastRun != "" && now.Sub(store.ParseTime(sch.LastRun)) < every) {
				continue
			}
			release, ok := s.lockAccount(o.ID)
			if !ok {
				continue
			}
			func() {
				defer release()
				one, cancel := context.WithTimeout(ctx, backupTimeout)
				defer cancel()
				p := &principal{User: o} // the account backs itself up, with its own rights
				sch.LastRun = store.Format(now) // a failing backup is retried next period, not every tick
				if err := s.saveSchedule(one, o.ID, sch); err != nil {
					s.Log.Warn("scheduled backup: cannot save state", "account", o.Username, "err", err)
					return
				}
				if _, err := s.runBackup(one, p, o, "scheduled", sch.Files, sch.Databases); err != nil {
					s.Log.Warn("scheduled backup failed", "account", o.Username, "err", err)
					return
				}
				s.pruneBackups(one, p, o, sch.Keep)
			}()
		}
		if len(users) < 500 {
			return
		}
	}
}

// RunBackups checks the schedules until ctx ends.
func (s *Server) RunBackups(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.runDueBackups(ctx, &store.User{Role: "admin", Status: "active"}, now)
		}
	}
}

// ---- handlers ----

// longRequest detaches slow work from the browser connection and allows it more time to answer.
func longRequest(w http.ResponseWriter, r *http.Request) (context.Context, context.CancelFunc) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(backupTimeout + 10*time.Second))
	return context.WithTimeout(context.WithoutCancel(r.Context()), backupTimeout)
}

func (rt *router) backupList(w http.ResponseWriter, r *http.Request, p *principal) {
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	runs, err := rt.s.Store.ListBackups(r.Context(), o.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if runs == nil {
		runs = []*store.BackupRun{}
	}
	writeJSON(w, 200, map[string]any{"backups": runs, "schedule": rt.s.backupSchedule(r.Context(), o.ID)})
}

func (rt *router) backupCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	o := rt.fsTarget(w, r, p)
	if o == nil {
		return
	}
	var req struct {
		Files     bool `json:"files"`
		Databases bool `json:"databases"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	release, ok := s.lockAccount(o.ID)
	if !ok {
		writeProblem(w, 409, "conflict", "Conflict", "a backup or restore of this account is already running", nil)
		return
	}
	defer release()
	ctx, cancel := longRequest(w, r)
	defer cancel()
	run, err := s.runBackup(ctx, p, o, "manual", req.Files, req.Databases)
	if err != nil {
		s.auditLog(r, p, "backup.create", "account", idStr(o.ID), "error", map[string]any{"error": err.Error()})
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "backup.create", "account", idStr(o.ID), "success", map[string]any{"backup": run.ID})
	writeJSON(w, 201, map[string]any{"backup": run})
}

func (rt *router) loadBackup(w http.ResponseWriter, r *http.Request, p *principal) (*store.BackupRun, *store.User) {
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	b, err := rt.s.Store.GetBackup(r.Context(), id)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	o, err := rt.s.Store.GetUser(r.Context(), b.UserID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	if !rt.can(w, r, p, auth.AccountView, o) {
		return nil, nil
	}
	if o.Status != "active" && p.User.Role == "user" {
		writeProblem(w, 403, "account_suspended", "Account suspended", "", nil)
		return nil, nil
	}
	return b, o
}

func (rt *router) backupRestore(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	b, o := rt.loadBackup(w, r, p)
	if b == nil {
		return
	}
	var req struct {
		Files     bool `json:"files"`
		Databases bool `json:"databases"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	var scope backupScope
	if b.Status != "succeeded" || json.Unmarshal([]byte(b.Scope), &scope) != nil || path.Dir(b.Dir) != backupRoot {
		s.fail(w, r, fmt.Errorf("%w: this backup cannot be restored", validate.ErrInvalid), false)
		return
	}
	if (!req.Files || !scope.Files) && (!req.Databases || len(scope.Databases) == 0) {
		s.fail(w, r, fmt.Errorf("%w: choose something this backup contains", validate.ErrInvalid), false)
		return
	}
	release, ok := s.lockAccount(o.ID)
	if !ok {
		writeProblem(w, 409, "conflict", "Conflict", "a backup or restore of this account is already running", nil)
		return
	}
	defer release()
	ctx, cancel := longRequest(w, r)
	defer cancel()
	fail := func(err error) {
		s.auditLog(r, p, "backup.restore", "account", idStr(o.ID), "error", map[string]any{"backup": b.ID, "error": err.Error()})
		s.fail(w, r, err, p.User.Role == "admin")
	}
	var done, skipped []string
	if req.Files && scope.Files {
		if _, err := s.fs(ctx, p, o, proto.FSRequest{Op: "extract", Path: b.Dir + "/files.tar.gz", Dest: ".", Overwrite: true}); err != nil {
			fail(err)
			return
		}
		done = append(done, "website files")
	}
	if req.Databases {
		current, err := s.Store.ListDatabases(ctx, o.ID)
		if err != nil {
			fail(err)
			return
		}
		exists := map[string]bool{}
		for _, d := range current {
			exists[d.Name] = true
		}
		for _, name := range scope.Databases {
			if !exists[name] { // only into a database the account still owns
				skipped = append(skipped, name)
				continue
			}
			var out proto.DBMaintainResult
			if err := s.Agent.Call(ctx, proto.ActDBImport, p.actor(), proto.DBImportArgs{Owner: owner(o), Name: name, Path: b.Dir + "/" + dumpName(name)}, &out); err != nil {
				fail(err)
				return
			}
			done = append(done, "database "+name)
		}
	}
	s.auditLog(r, p, "backup.restore", "account", idStr(o.ID), "success", map[string]any{"backup": b.ID})
	writeJSON(w, 200, map[string]any{"restored": done, "skipped": skipped})
}

func (rt *router) backupDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	b, o := rt.loadBackup(w, r, p)
	if b == nil {
		return
	}
	release, ok := s.lockAccount(o.ID)
	if !ok {
		writeProblem(w, 409, "conflict", "Conflict", "a backup or restore of this account is already running", nil)
		return
	}
	defer release()
	if err := s.removeBackup(r.Context(), p, o, b); err != nil {
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "backup.delete", "account", idStr(o.ID), "success", map[string]any{"backup": b.ID})
	w.WriteHeader(http.StatusNoContent)
}

func (rt *router) backupSchedulePut(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	o := rt.fsTarget(w, r, p)
	if o == nil {
		return
	}
	var req struct {
		Frequency string `json:"frequency"`
		Keep      int    `json:"keep"`
		Files     bool   `json:"files"`
		Databases bool   `json:"databases"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if (req.Frequency != "off" && req.Frequency != "daily" && req.Frequency != "weekly") || req.Keep < 1 || req.Keep > maxKeep || (!req.Files && !req.Databases) {
		s.fail(w, r, fmt.Errorf("%w: choose off, daily or weekly, keep 1-%d, and include files or databases", validate.ErrInvalid, maxKeep), false)
		return
	}
	sch := s.backupSchedule(r.Context(), o.ID)
	sch.Frequency, sch.Keep, sch.Files, sch.Databases = req.Frequency, req.Keep, req.Files, req.Databases
	if err := s.saveSchedule(r.Context(), o.ID, sch); err != nil {
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "backup.schedule", "account", idStr(o.ID), "success", map[string]any{"frequency": sch.Frequency})
	writeJSON(w, 200, map[string]any{"schedule": sch})
}
