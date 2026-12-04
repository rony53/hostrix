package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/hostrix/hostrix/db"
	"github.com/hostrix/hostrix/internal/audit"
	"github.com/hostrix/hostrix/internal/store"
)

func open(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Migrate(context.Background(), db.Panel, "migrations"); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMigrateIdempotent(t *testing.T) {
	s := open(t)
	if err := s.Migrate(context.Background(), db.Panel, "migrations"); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	var n int
	_ = s.DB.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&n)
	if n != 7 {
		t.Errorf("want 7 applied migrations, got %d", n)
	}
	if v := s.GetSetting(context.Background(), "uid.next", ""); v != "10000" {
		t.Errorf("uid.next = %q", v)
	}
}

func TestUsersAndUIDAllocation(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	admin, err := s.CreateUser(ctx, store.NewUser{Username: "boss", Email: "a@b.co", PasswordHash: "h", Role: "admin"})
	if err != nil || admin.UID != nil {
		t.Fatalf("admin: %v %+v", err, admin)
	}
	a, err := s.CreateUser(ctx, store.NewUser{Username: "alice", Email: "a@x.co", PasswordHash: "h", Role: "user", ParentID: &admin.ID, Hosting: true})
	if err != nil || *a.UID != 10000 || *a.GID != 10000 || *a.LinuxUser != "alice" {
		t.Fatalf("alice: %v %+v", err, a)
	}
	b, _ := s.CreateUser(ctx, store.NewUser{Username: "bobby", Email: "b@x.co", PasswordHash: "h", Role: "user", ParentID: &admin.ID, Hosting: true})
	if *b.UID != 10001 {
		t.Errorf("bob uid = %d", *b.UID)
	}
	if _, err := s.CreateUser(ctx, store.NewUser{Username: "alice", Email: "z@x.co", PasswordHash: "h", Role: "user"}); !errors.Is(err, store.ErrConflict) {
		t.Errorf("duplicate username: %v", err)
	}
	if _, err := s.CreateUser(ctx, store.NewUser{Username: "Bad_Name", Email: "z@x.co", PasswordHash: "h", Role: "user"}); err == nil {
		t.Error("DB CHECK must reject bad username")
	}
}

func TestListVisibility(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	admin, _ := s.CreateUser(ctx, store.NewUser{Username: "boss", Email: "a@b.co", PasswordHash: "h", Role: "admin"})
	r1, _ := s.CreateUser(ctx, store.NewUser{Username: "resone", Email: "r1@b.co", PasswordHash: "h", Role: "reseller", ParentID: &admin.ID})
	r2, _ := s.CreateUser(ctx, store.NewUser{Username: "restwo", Email: "r2@b.co", PasswordHash: "h", Role: "reseller", ParentID: &admin.ID})
	c1, _ := s.CreateUser(ctx, store.NewUser{Username: "custone", Email: "c1@b.co", PasswordHash: "h", Role: "user", ParentID: &r1.ID})
	_, _ = s.CreateUser(ctx, store.NewUser{Username: "custtwo", Email: "c2@b.co", PasswordHash: "h", Role: "user", ParentID: &r2.ID})

	all, _ := s.ListUsers(ctx, admin, 100, 0)
	if len(all) != 5 {
		t.Errorf("admin sees %d, want 5", len(all))
	}
	rs, _ := s.ListUsers(ctx, r1, 100, 0)
	if len(rs) != 2 { // itself + custone
		t.Errorf("reseller sees %d, want 2", len(rs))
	}
	us, _ := s.ListUsers(ctx, c1, 100, 0)
	if len(us) != 1 || us[0].ID != c1.ID {
		t.Errorf("user must see only self: %+v", us)
	}
}

func TestPackagesAndDeleteGuard(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	admin, _ := s.CreateUser(ctx, store.NewUser{Username: "boss", Email: "a@b.co", PasswordHash: "h", Role: "admin"})
	p, err := s.CreatePackage(ctx, store.DefaultPackage(admin.ID, "starter"))
	if err != nil || p.DiskMB != 1024 || p.Isolation != "shared" {
		t.Fatalf("pkg: %v %+v", err, p)
	}
	if _, err := s.CreatePackage(ctx, store.DefaultPackage(admin.ID, "starter")); !errors.Is(err, store.ErrConflict) {
		t.Errorf("dup name: %v", err)
	}
	p.DiskMB = 2048
	up, err := s.UpdatePackage(ctx, p.ID, *p)
	if err != nil || up.DiskMB != 2048 {
		t.Fatalf("update: %v", err)
	}
	u, _ := s.CreateUser(ctx, store.NewUser{Username: "alice", Email: "a@x.co", PasswordHash: "h", Role: "user", ParentID: &admin.ID, PackageID: &p.ID})
	if err := s.DeletePackage(ctx, p.ID); !errors.Is(err, store.ErrConflict) {
		t.Errorf("deleting in-use package: %v", err)
	}
	if err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePackage(ctx, p.ID); err != nil {
		t.Errorf("delete unused: %v", err)
	}
	if err := s.DeletePackage(ctx, 999); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
}

func TestTOTPReplayAndRecovery(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	u, _ := s.CreateUser(ctx, store.NewUser{Username: "alice", Email: "a@x.co", PasswordHash: "h", Role: "user"})
	if ok, _ := s.AdvanceTOTPStep(ctx, u.ID, 100); !ok {
		t.Error("first use must succeed")
	}
	if ok, _ := s.AdvanceTOTPStep(ctx, u.ID, 100); ok {
		t.Error("replay of same step must fail")
	}
	if ok, _ := s.AdvanceTOTPStep(ctx, u.ID, 99); ok {
		t.Error("older step must fail")
	}
	_ = s.ReplaceRecoveryCodes(ctx, u.ID, []string{"h1", "h2"})
	if ok, _ := s.UseRecoveryCode(ctx, u.ID, "h1"); !ok {
		t.Error("recovery code should work once")
	}
	if ok, _ := s.UseRecoveryCode(ctx, u.ID, "h1"); ok {
		t.Error("recovery code must be single-use")
	}
}

func TestLockout(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	u, _ := s.CreateUser(ctx, store.NewUser{Username: "alice", Email: "a@x.co", PasswordHash: "h", Role: "user"})
	for i := 0; i < 3; i++ {
		_ = s.RecordLoginResult(ctx, u.ID, false, 3, "2999-01-01T00:00:00.000Z")
	}
	got, _ := s.GetUser(ctx, u.ID)
	if got.LockedUntil == nil || got.FailedLogins != 3 {
		t.Errorf("lockout not set: %+v", got)
	}
	_ = s.RecordLoginResult(ctx, u.ID, true, 3, "")
	got, _ = s.GetUser(ctx, u.ID)
	if got.LockedUntil != nil || got.FailedLogins != 0 {
		t.Errorf("success must reset: %+v", got)
	}
}

func TestSessionsAndTokens(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	u, _ := s.CreateUser(ctx, store.NewUser{Username: "alice", Email: "a@x.co", PasswordHash: "h", Role: "user"})
	if err := s.CreateSession(ctx, store.Session{IDHash: "abc", UserID: u.ID, CSRFSecret: "c", IP: "1.2.3.4", ExpiresAt: "2999-01-01T00:00:00.000Z"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSession(ctx, "abc")
	if err != nil || got.UserID != u.ID {
		t.Fatalf("get: %v", err)
	}
	_ = s.DeleteUserSessions(ctx, u.ID)
	if _, err := s.GetSession(ctx, "abc"); !errors.Is(err, store.ErrNotFound) {
		t.Error("session must be gone")
	}
	id, err := s.CreateAPIToken(ctx, store.APIToken{UserID: u.ID, Name: "ci", TokenHash: "h1", Prefix: "hx_abcd", Scopes: `["*"]`})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAPITokenByHash(ctx, "h1"); err != nil {
		t.Error(err)
	}
	if err := s.DeleteAPIToken(ctx, id, u.ID+1); !errors.Is(err, store.ErrNotFound) {
		t.Error("must not delete another user's token")
	}
	if err := s.DeleteAPIToken(ctx, id, u.ID); err != nil {
		t.Error(err)
	}
}

func TestAuditChain(t *testing.T) {
	as, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = as.Close() }()
	ctx := context.Background()
	if err := as.Migrate(ctx, db.Audit, "audit_migrations"); err != nil {
		t.Fatal(err)
	}
	l, err := audit.New(as)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := l.Write(ctx, audit.Entry{ActorName: "admin", Action: "account.create", Detail: map[string]any{"user": "x", "password": "hunter2"}}); err != nil {
			t.Fatal(err)
		}
	}
	if bad, err := l.Verify(ctx); err != nil || bad != 0 {
		t.Fatalf("intact chain reported broken at %d: %v", bad, err)
	}
	var detail string
	_ = as.DB.QueryRow(`SELECT detail FROM audit_log WHERE id=1`).Scan(&detail)
	if detail != `{"password":"[redacted]","user":"x"}` {
		t.Errorf("secret not redacted: %s", detail)
	}
	if _, err := as.DB.Exec(`UPDATE audit_log SET action='x' WHERE id=2`); err == nil {
		t.Error("UPDATE must be blocked by trigger")
	}
	if _, err := as.DB.Exec(`DELETE FROM audit_log`); err == nil {
		t.Error("DELETE must be blocked by trigger")
	}
	// A restart continues the chain.
	l2, _ := audit.New(as)
	_ = l2.Write(ctx, audit.Entry{ActorName: "admin", Action: "x"})
	if bad, _ := l2.Verify(ctx); bad != 0 {
		t.Errorf("chain broken after restart at %d", bad)
	}
}
