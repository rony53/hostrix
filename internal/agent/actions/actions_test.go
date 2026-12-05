package actions

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/platform"
	"github.com/hostrix/hostrix/internal/agent/txn"
	"github.com/hostrix/hostrix/internal/proto"
)

// fakeRunner simulates the handful of system tools the account actions use.
type fakeRunner struct {
	mu     sync.Mutex
	calls  []string
	users  map[string]*pwEntry // name -> entry
	failOn string              // "bin arg0" prefix that should exit 1
	home   string
	output map[string]string // exact command line -> its output
}

func newFake(home string) *fakeRunner { return &fakeRunner{users: map[string]*pwEntry{}, home: home} }

func (f *fakeRunner) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := c.Bin + " " + strings.Join(c.Args, " ")
	f.calls = append(f.calls, line)
	if f.failOn != "" && strings.HasPrefix(line, f.failOn) {
		return execx.Result{Code: 1, Stderr: "injected failure"}, nil
	}
	if out, ok := f.output[line]; ok {
		return execx.Result{Stdout: out}, nil
	}
	if c.Bin == "mariadb-dump" && c.Stdout != nil {
		_, _ = c.Stdout.Write([]byte("-- fake dump\nCREATE TABLE t (id int);\n"))
	}
	switch c.Bin {
	case "getent":
		key := c.Args[1]
		for _, u := range f.users {
			if u.Name == key || (key != "" && key == itoa(u.UID)) {
				return execx.Result{Stdout: u.Name + ":x:" + itoa(u.UID) + ":" + itoa(u.GID) + "::" + u.Home + ":/usr/sbin/nologin\n"}, nil
			}
		}
		return execx.Result{Code: 2}, nil
	case "useradd":
		var uid, gid, home, name string
		for i := 0; i < len(c.Args); i++ {
			switch c.Args[i] {
			case "--uid":
				uid = c.Args[i+1]
			case "--gid":
				gid = c.Args[i+1]
			case "--home-dir":
				home = c.Args[i+1]
			}
		}
		name = c.Args[len(c.Args)-1]
		f.users[name] = &pwEntry{Name: name, UID: atoi(uid), GID: atoi(gid), Home: home}
	case "userdel":
		delete(f.users, c.Args[len(c.Args)-1])
	}
	return execx.Result{}, nil
}

func (f *fakeRunner) called(prefix string) int {
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func itoa(v int64) string { return strings.TrimSpace(strings.Join([]string{formatInt(v)}, "")) }
func formatInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
func atoi(s string) int64 { var v int64; _ = json.Unmarshal([]byte(s), &v); return v }

func testEnv(t *testing.T) (*Env, *fakeRunner) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	sd := filepath.Join(dir, "systemd")
	_ = os.MkdirAll(home, 0o755)
	_ = os.MkdirAll(sd, 0o755)
	f := newFake(home)
	return &Env{Run: f, Paths: Paths{HomeBase: home, SystemdDir: sd}, Plat: platform.Info{ID: "ubuntu", Family: "debian"},
		Locks: &txn.Locks{}, Chown: func(string, int, int) error { return nil },
		FChown:    func(*os.File, int, int) error { return nil },
		RootChown: func(*os.Root, string, int, int) error { return nil }}, f
}

func raw(t *testing.T, v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func createArgs(name string, uid int64) proto.AccountCreateArgs {
	return proto.AccountCreateArgs{Username: name, UID: uid, GID: uid,
		Limits: proto.Limits{DiskMB: 1024, Inodes: 200000, CPUPercent: 100, MemoryMB: 512, MaxProcesses: 100, IOWeight: 100}}
}

func TestAccountCreate(t *testing.T) {
	e, f := testEnv(t)
	res, err := accountCreate(context.Background(), e, raw(t, createArgs("alice", 10000)))
	if err != nil {
		t.Fatal(err)
	}
	_ = res
	if f.called("groupadd --gid 10000 alice") != 1 || f.called("useradd --uid 10000 --gid 10000") != 1 {
		t.Errorf("unexpected calls: %v", f.calls)
	}
	// useradd is always invoked with an argv array whose last element is the validated name
	for _, c := range f.calls {
		if strings.HasPrefix(c, "useradd") && !strings.HasSuffix(c, " alice") {
			t.Errorf("useradd command malformed: %s", c)
		}
	}
	conf, err := os.ReadFile(filepath.Join(e.Paths.SystemdDir, "user-10000.slice.d", "50-hostrix.conf"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CPUQuota=100%", "MemoryMax=512M", "TasksMax=100", "IOWeight=100"} {
		if !strings.Contains(string(conf), want) {
			t.Errorf("slice drop-in missing %q:\n%s", want, conf)
		}
	}
	for _, d := range accountDirs {
		if st, err := os.Stat(filepath.Join(e.home("alice"), d)); err != nil || !st.IsDir() {
			t.Errorf("dir %s not created", d)
		}
	}
	if f.called("setquota -u alice 1048576 1048576 200000 200000 -a") != 1 {
		t.Errorf("quota call missing: %v", f.calls)
	}
}

func TestAccountCreateIdempotent(t *testing.T) {
	e, f := testEnv(t)
	for i := 0; i < 2; i++ {
		if _, err := accountCreate(context.Background(), e, raw(t, createArgs("alice", 10000))); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
	}
	if f.called("useradd") != 1 {
		t.Errorf("useradd must run once, ran %d", f.called("useradd"))
	}
}

func TestAccountCreateConflicts(t *testing.T) {
	e, f := testEnv(t)
	f.users["alice"] = &pwEntry{Name: "alice", UID: 10005, GID: 10005, Home: e.home("alice")}
	if _, err := accountCreate(context.Background(), e, raw(t, createArgs("alice", 10000))); err == nil {
		t.Error("same name different uid must conflict")
	}
	f.users["zed"] = &pwEntry{Name: "zed", UID: 10001, Home: "/home/zed"}
	if _, err := accountCreate(context.Background(), e, raw(t, createArgs("carol", 10001))); err == nil {
		t.Error("uid in use must conflict")
	}
}

func TestAccountCreateRollsBack(t *testing.T) {
	e, f := testEnv(t)
	f.failOn = "systemctl daemon-reload" // fails after useradd and the drop-in write
	_, err := accountCreate(context.Background(), e, raw(t, createArgs("alice", 10000)))
	if err == nil {
		t.Fatal("expected failure")
	}
	if f.called("userdel --remove alice") != 1 || f.called("groupdel alice") != 1 {
		t.Errorf("rollback did not remove user/group: %v", f.calls)
	}
	if _, serr := os.Stat(filepath.Join(e.Paths.SystemdDir, "user-10000.slice.d", "50-hostrix.conf")); !os.IsNotExist(serr) {
		t.Error("drop-in must be removed on rollback")
	}
	if _, ok := f.users["alice"]; ok {
		t.Error("user must not exist after rollback")
	}
}

func TestValidationRejectsBadInput(t *testing.T) {
	e, f := testEnv(t)
	bad := []proto.AccountCreateArgs{
		createArgs("root", 10000), createArgs("Alice", 10000), createArgs("a;rm -rf /", 10000), createArgs("../x", 10000),
		createArgs("alice", 0), createArgs("alice", 999), createArgs("alice", 70000),
	}
	mismatch := createArgs("alice", 10000)
	mismatch.GID = 10001
	bad = append(bad, mismatch)
	neg := createArgs("alice", 10000)
	neg.Limits.MemoryMB = -1
	bad = append(bad, neg)
	for i, a := range bad {
		if _, err := accountCreate(context.Background(), e, raw(t, a)); err == nil {
			t.Errorf("case %d accepted: %+v", i, a)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("no command may run for invalid input: %v", f.calls)
	}
	// unknown JSON fields and trailing garbage are rejected
	if _, err := accountCreate(context.Background(), e, json.RawMessage(`{"username":"alice","uid":10000,"gid":10000,"limits":{},"shell":"/bin/bash"}`)); err == nil {
		t.Error("unknown field must be rejected")
	}
}

func TestRequireAccountGuardsSystemUsers(t *testing.T) {
	e, f := testEnv(t)
	f.users["alice"] = &pwEntry{Name: "alice", UID: 10000, GID: 10000, Home: e.home("alice")}
	f.users["bobby"] = &pwEntry{Name: "bobby", UID: 500, GID: 500, Home: e.home("bobby")} // below managed range
	f.users["carol"] = &pwEntry{Name: "carol", UID: 10002, GID: 10002, Home: "/root"}     // wrong home
	ctx := context.Background()
	if _, err := accountDelete(ctx, e, raw(t, proto.AccountDeleteArgs{Username: "bobby", UID: 500})); err == nil {
		t.Error("uid < 10000 must be rejected by validation")
	}
	if _, err := accountDelete(ctx, e, raw(t, proto.AccountDeleteArgs{Username: "carol", UID: 10002})); err == nil {
		t.Error("account with foreign home must be refused")
	}
	if _, err := accountDelete(ctx, e, raw(t, proto.AccountDeleteArgs{Username: "alice", UID: 10099})); err == nil {
		t.Error("uid mismatch must be refused")
	}
	if f.called("userdel") != 0 {
		t.Errorf("userdel must not run: %v", f.calls)
	}
}

func TestSuspendDeleteLifecycle(t *testing.T) {
	e, f := testEnv(t)
	ctx := context.Background()
	if _, err := accountCreate(ctx, e, raw(t, createArgs("alice", 10000))); err != nil {
		t.Fatal(err)
	}
	ref := proto.AccountRefArgs{Username: "alice", UID: 10000}
	if _, err := accountSuspend(ctx, e, raw(t, ref)); err != nil {
		t.Fatal(err)
	}
	if f.called("usermod --expiredate 1 alice") != 1 || f.called("pkill -KILL -U 10000") != 1 {
		t.Errorf("suspend calls: %v", f.calls)
	}
	if _, err := accountUnsuspend(ctx, e, raw(t, ref)); err != nil {
		t.Fatal(err)
	}
	if f.called("usermod --expiredate  alice") != 1 { // empty value clears the expiry
		t.Errorf("unsuspend calls: %v", f.calls)
	}
	del := proto.AccountDeleteArgs{Username: "alice", UID: 10000}
	for i := 0; i < 2; i++ { // second run must be a no-op success (idempotent)
		if _, err := accountDelete(ctx, e, raw(t, del)); err != nil {
			t.Fatalf("delete run %d: %v", i, err)
		}
	}
	if _, err := os.Stat(e.sliceDir(10000)); !os.IsNotExist(err) {
		t.Error("slice drop-in dir must be removed")
	}
	if f.called("userdel --remove alice") != 1 {
		t.Errorf("userdel count: %v", f.calls)
	}
}

func TestDispatchRoleAndUnknown(t *testing.T) {
	e, _ := testEnv(t)
	reg := Registry()
	r := proto.Request{ID: "1", Action: proto.ActServiceControl, Args: raw(t, proto.ServiceControlArgs{Name: "nginx", Op: "restart"}),
		Actor: proto.Actor{Role: "reseller"}}
	if resp := Dispatch(context.Background(), e, reg, &r); resp.OK || resp.Error.Code != proto.CodeForbidden {
		t.Errorf("reseller must not control services: %+v", resp)
	}
	r.Action = "rm.rf"
	if resp := Dispatch(context.Background(), e, reg, &r); resp.Error == nil || resp.Error.Code != proto.CodeUnknown {
		t.Errorf("unknown action: %+v", resp)
	}
	r.Action, r.Actor.Role = proto.ActPing, "user"
	if resp := Dispatch(context.Background(), e, reg, &r); !resp.OK {
		t.Errorf("ping: %+v", resp)
	}
}

func TestServiceControlRules(t *testing.T) {
	e, f := testEnv(t)
	ctx := context.Background()
	if _, err := serviceControl(ctx, e, raw(t, proto.ServiceControlArgs{Name: "nginx", Op: "restart"})); err != nil {
		t.Fatal(err)
	}
	if f.called("systemctl restart nginx.service") != 1 {
		t.Errorf("calls: %v", f.calls)
	}
	for _, a := range []proto.ServiceControlArgs{{Name: "hostrix-agent", Op: "stop"}, {Name: "hostrix-api", Op: "stop"}, {Name: "sshd; reboot", Op: "stop"}, {Name: "nginx", Op: "disable"}, {Name: "../../x", Op: "start"}} {
		if _, err := serviceControl(ctx, e, raw(t, a)); err == nil {
			t.Errorf("%+v accepted", a)
		}
	}
	e.Plat.Family = "rhel"
	if _, err := serviceControl(ctx, e, raw(t, proto.ServiceControlArgs{Name: "ssh", Op: "reload"})); err != nil {
		t.Fatal(err)
	}
	if f.called("systemctl reload sshd.service") != 1 {
		t.Errorf("rhel unit mapping: %v", f.calls)
	}
}
