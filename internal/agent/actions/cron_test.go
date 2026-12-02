//go:build linux

package actions

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestCronSync(t *testing.T) {
	s := newSvc(t)
	s.Paths.CronDir = filepath.Join(s.root, "cron")
	sync := func(jobs ...proto.CronJob) error {
		_, err := s.call(t, cronSync, aliceA, proto.CronSyncArgs{Owner: alice, Jobs: jobs})
		return err
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	if err := sync(proto.CronJob{ID: 1, Schedule: "0 3 * * *", Command: `echo "100%" $HOME`}, proto.CronJob{ID: 2, Schedule: "*/5 * * * *", Command: "true"}); err != nil {
		t.Fatal(err)
	}
	unit := filepath.Join(s.Paths.SystemdDir, "hostrix-cron-u10000-1")
	service, timer := read(unit+".service"), read(unit+".timer")
	for _, want := range []string{"User=alice", "Slice=user-10000.slice", "NoNewPrivileges=yes", "TemporaryFileSystem=", "BindPaths=" + s.home("alice")} {
		if !strings.Contains(service, want) {
			t.Errorf("service lacks %s:\n%s", want, service)
		}
	}
	if strings.Contains(service, "100%") || !strings.Contains(timer, "OnCalendar=*-*-* 03:00:00") {
		t.Errorf("the command must stay out of unit files:\n%s\n%s", service, timer)
	}
	script := filepath.Join(s.Paths.CronDir, "u10000-1.sh")
	if !strings.HasSuffix(read(script), "\necho \"100%\" $HOME\n") {
		t.Errorf("script: %q", read(script))
	}
	if st, err := os.Stat(script); err != nil || st.Mode().Perm() != 0o640 {
		t.Errorf("script mode: %v %v", st, err)
	}
	if s.f.called("systemctl enable --now hostrix-cron-u10000-2.timer") != 1 {
		t.Errorf("calls: %v", s.f.calls)
	}
	// a job that is no longer wanted disappears
	if err := sync(proto.CronJob{ID: 2, Schedule: "*/5 * * * *", Command: "true"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unit + ".timer"); !os.IsNotExist(err) || s.f.called("systemctl disable --now hostrix-cron-u10000-1.timer") != 1 {
		t.Errorf("job 1 not removed: %v", s.f.calls)
	}
	// anything invalid changes nothing
	before := len(s.f.calls)
	for _, j := range []proto.CronJob{{ID: 3, Schedule: "bad", Command: "true"}, {ID: 3, Schedule: "* * * * *", Command: "a\nUser=root"}, {ID: 0, Schedule: "* * * * *", Command: "true"}} {
		if sync(j) == nil {
			t.Errorf("accepted %+v", j)
		}
	}
	for _, c := range s.f.calls[before:] {
		if strings.HasPrefix(c, "systemctl") {
			t.Errorf("an invalid request reached systemd: %s", c)
		}
	}
	if _, err := s.call(t, cronSync, aliceA, proto.CronSyncArgs{Owner: proto.Owner{Username: "bobby", UID: 10001, GID: 10001}}); err == nil {
		t.Error("a customer managed another account's jobs")
	}
	if w := s.removeAccountCron(t.Context(), 10000); len(w) != 0 {
		t.Errorf("warnings: %v", w)
	}
	if left := s.installedCron(10000); len(left) != 0 {
		t.Errorf("left over: %v", left)
	}
}
