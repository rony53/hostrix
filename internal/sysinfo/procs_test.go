package sysinfo

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// fakeProc writes one process; ticks are split between user and system time.
func fakeProc(t *testing.T, root string, pid, uid, ticks, start, anonKB int) {
	t.Helper()
	dir := filepath.Join(root, fmt.Sprint(pid))
	write(t, filepath.Join(dir, "stat"), fmt.Sprintf("%d (php-fpm: pool (x) ) S 1 1 1 0 -1 0 0 0 0 0 %d 1 0 0 20 0 1 0 %d 0 0\n", pid, ticks-1, start))
	write(t, filepath.Join(dir, "status"), fmt.Sprintf("Name:\tphp-fpm\nUid:\t%d\t%d\t%d\t%d\nVmRSS:\t999999 kB\nRssAnon:\t%d kB\n", uid, uid, uid, uid, anonKB))
}

func TestUsagePerUser(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "stat"), "cpu  0 0 0 1000 0 0 0 0\n")
	fakeProc(t, root, 10, 10000, 100, 5, 1000)
	fakeProc(t, root, 11, 10001, 50, 6, 500)
	s := NewSamplerAt(root)
	s.Sample()
	if u := s.User(10000); u.Processes != 1 || u.MemoryBytes != 1000*1024 || u.CPUPercent != 0 {
		t.Fatalf("first sample: %+v", u)
	}
	write(t, filepath.Join(root, "stat"), "cpu  100 0 0 1100 0 0 0 0\n") // 200 ticks later
	fakeProc(t, root, 10, 10000, 150, 5, 2000)                           // 50 more ticks
	fakeProc(t, root, 12, 10000, 10, 900, 100)                           // started in between
	s.Sample()
	u := s.User(10000)
	want := 100 * float64(s.Latest().NumCPU) * 60 / 200
	if u.Processes != 2 || u.MemoryBytes != 2100*1024 || math.Abs(u.CPUPercent-want) > 0.01 {
		t.Errorf("second sample: %+v want cpu %v", u, want)
	}
	if o := s.User(10001); o.CPUPercent != 0 || o.Processes != 1 {
		t.Errorf("idle user: %+v", o)
	}
	if n := s.User(4242); n != (UserUsage{}) {
		t.Errorf("unknown user: %+v", n)
	}
}
