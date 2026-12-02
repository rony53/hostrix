//go:build linux

package actions

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestAppSync(t *testing.T) {
	s := newSvc(t)
	s.Paths.AppDir = filepath.Join(s.root, "apps")
	sync := func(apps ...proto.AppUnit) error {
		_, err := s.call(t, appSync, aliceA, proto.AppSyncArgs{Owner: alice, Apps: apps})
		return err
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	app := proto.AppUnit{ID: 4, Dir: "apps/api", Entry: "src/server.js", Port: 20001, Env: map[string]string{"SECRET": `a "b" \c $HOME`}}
	if err := sync(app); err != nil {
		t.Fatal(err)
	}
	unit := read(filepath.Join(s.Paths.SystemdDir, "hostrix-app-u10000-4.service"))
	for _, want := range []string{"User=alice", "Slice=user-10000.slice", "SocketBindAllow=tcp:20001", "SocketBindDeny=any", "NoNewPrivileges=yes",
		"ExecStart=/usr/bin/node " + s.home("alice") + "/apps/api/src/server.js"} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	env := filepath.Join(s.Paths.AppDir, "u10000-4.env")
	if strings.Contains(unit, "SECRET") || !strings.Contains(read(env), `SECRET="a \"b\" \\c $HOME"`) {
		t.Errorf("env: %q", read(env))
	}
	if st, err := os.Stat(env); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("env mode: %v %v", st, err)
	}
	before := len(s.f.calls)
	for _, bad := range []proto.AppUnit{
		{ID: 5, Dir: "../bobby", Entry: "a.js", Port: 20002}, {ID: 5, Dir: "a", Entry: "run.sh", Port: 20002}, {ID: 5, Dir: "a", Entry: "a.js", Port: 80},
		{ID: 5, Dir: "a b", Entry: "a.js", Port: 20002}, {ID: 5, Dir: "a", Entry: "a.js", Port: 20002, Env: map[string]string{"PORT": "1"}},
		{ID: 5, Dir: "a", Entry: "a.js", Port: 20002, Env: map[string]string{"X": "1\nUser=root"}},
	} {
		if sync(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	for _, c := range s.f.calls[before:] {
		if strings.HasPrefix(c, "systemctl") {
			t.Errorf("an invalid request reached systemd: %s", c)
		}
	}
	if _, err := s.call(t, appControl, aliceA, proto.AppControlArgs{Owner: alice, ID: 4, Op: "install", Dir: "apps/api"}); err != nil {
		t.Fatal(err)
	}
	if s.f.called("systemd-run --unit=hostrix-npm-u10000-4 --wait") != 1 {
		t.Errorf("calls: %v", s.f.calls)
	}
	if _, err := s.call(t, appControl, aliceA, proto.AppControlArgs{Owner: alice, ID: 4, Op: "stop; reboot"}); err == nil {
		t.Error("unknown operation accepted")
	}
	if err := sync(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(env); !os.IsNotExist(err) || len(s.installedApps(10000)) != 0 {
		t.Error("stopped application left behind")
	}
}
