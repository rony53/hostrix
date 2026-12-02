package auth

import (
	"strings"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/store"
)

var fast = Params{Memory: 8, Time: 1, Threads: 1, KeyLen: 32, SaltLen: 16}

func TestPasswordHashVerify(t *testing.T) {
	h, err := Hash("correct horse battery", fast)
	if err != nil || !strings.HasPrefix(h, "$argon2id$v=19$m=8,t=1,p=1$") {
		t.Fatalf("hash: %v %s", err, h)
	}
	if ok, err := Verify("correct horse battery", h); !ok || err != nil {
		t.Errorf("verify good: %v %v", ok, err)
	}
	if ok, _ := Verify("wrong", h); ok {
		t.Error("wrong password verified")
	}
	h2, _ := Hash("correct horse battery", fast)
	if h == h2 {
		t.Error("salts must differ")
	}
	for _, bad := range []string{"", "plain", "$argon2id$v=19$m=8,t=1,p=1$x", "$bcrypt$v=19$m=8,t=1,p=1$YQ$YQ",
		"$argon2id$v=19$m=99999999,t=1,p=1$YQ$YQ"} {
		if _, err := Verify("x", bad); err == nil {
			t.Errorf("bad hash %q accepted", bad)
		}
	}
}

// RFC 6238 Appendix B test vector (SHA1, secret "12345678901234567890"), truncated to 6 digits.
func TestTOTPRFC6238(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	cases := map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"}
	for ts, want := range cases {
		got, err := TOTPCode(secret, time.Unix(ts, 0))
		if err != nil || got != want {
			t.Errorf("TOTP(%d) = %s,%v want %s", ts, got, err, want)
		}
	}
	step, ok := VerifyTOTP(secret, "287082", time.Unix(59+30, 0)) // one step skew allowed
	if !ok || step != 1 {
		t.Errorf("skew verify: %d %v", step, ok)
	}
	if _, ok := VerifyTOTP(secret, "287082", time.Unix(59+120, 0)); ok {
		t.Error("code far outside window accepted")
	}
	if _, ok := VerifyTOTP(secret, "12345", time.Unix(59, 0)); ok {
		t.Error("short code accepted")
	}
}

func TestRecoveryCodes(t *testing.T) {
	plain, hashes := NewRecoveryCodes(10)
	if len(plain) != 10 || len(hashes) != 10 || len(plain[0]) != 11 {
		t.Fatalf("unexpected: %v", plain)
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(3, time.Minute)
	now := time.Now()
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("k"); !ok {
			t.Fatalf("attempt %d denied", i)
		}
	}
	if ok, wait := l.Allow("k"); ok || wait <= 0 {
		t.Error("4th attempt must be denied with wait")
	}
	if ok, _ := l.Allow("other"); !ok {
		t.Error("other key must be independent")
	}
	now = now.Add(61 * time.Second)
	if ok, _ := l.Allow("k"); !ok {
		t.Error("window should have expired")
	}
}

func i64(v int64) *int64 { return &v }

func TestPolicyMatrix(t *testing.T) {
	admin := &store.User{ID: 1, Role: "admin", Status: "active"}
	res1 := &store.User{ID: 2, Role: "reseller", Status: "active", ParentID: i64(1)}
	res2 := &store.User{ID: 3, Role: "reseller", Status: "active", ParentID: i64(1)}
	cust1 := &store.User{ID: 4, Role: "user", Status: "active", ParentID: i64(2)}
	cust2 := &store.User{ID: 5, Role: "user", Status: "active", ParentID: i64(3)}
	susp := &store.User{ID: 6, Role: "admin", Status: "suspended"}

	type tc struct {
		name   string
		actor  *store.User
		act    Action
		target *store.User
		want   bool
	}
	cases := []tc{
		{"admin views anyone", admin, AccountView, cust2, true},
		{"admin manages reseller", admin, AccountManage, res1, true},
		{"admin cannot manage self", admin, AccountManage, admin, false},
		{"reseller views own customer", res1, AccountView, cust1, true},
		{"reseller cannot view other's customer", res1, AccountView, cust2, false},
		{"reseller cannot manage other reseller", res1, AccountManage, res2, false},
		{"reseller manages own customer", res1, AccountManage, cust1, true},
		{"reseller cannot manage other's customer", res1, AccountManage, cust2, false},
		{"reseller cannot touch admin", res1, AccountManage, admin, false},
		{"user views self", cust1, AccountView, cust1, true},
		{"user cannot view other", cust1, AccountView, cust2, false},
		{"user cannot create", cust1, AccountCreate, nil, false},
		{"user cannot manage packages", cust1, PackageManage, nil, false},
		{"reseller creates", res1, AccountCreate, nil, true},
		{"only admin server", res1, ServerView, nil, false},
		{"admin server", admin, ServerManage, nil, true},
		{"suspended actor denied", susp, ServerView, nil, false},
		{"nil actor denied", nil, ServerView, nil, false},
		{"unknown action denied", admin, Action("nope"), nil, false},
	}
	for _, c := range cases {
		if got := Can(c.actor, c.act, c.target); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	if !CanCreateRole(admin, "reseller") || CanCreateRole(res1, "reseller") || CanCreateRole(res1, "admin") || !CanCreateRole(res1, "user") || CanCreateRole(cust1, "user") {
		t.Error("CanCreateRole wrong")
	}
}
