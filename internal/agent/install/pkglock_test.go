package install

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/platform"
)

const debconfLocked = `debconf: DbDriver "config": /var/cache/debconf/config.dat is locked by another process: Resource temporarily unavailable`

// lockedFake reports a held lock for the first `busy` calls whose command contains match.
type lockedFake struct {
	match, stderr string
	busy          int
	attempts      int
	stdin         []string
}

func (f *lockedFake) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	if !strings.Contains(c.Bin+" "+strings.Join(c.Args, " "), f.match) {
		return execx.Result{}, nil
	}
	f.attempts++
	if c.Stdin != nil {
		b, _ := io.ReadAll(c.Stdin)
		f.stdin = append(f.stdin, string(b))
	}
	if f.attempts <= f.busy {
		return execx.Result{Code: 1, Stderr: f.stderr}, nil
	}
	return execx.Result{}, nil
}

func lockStep(f *lockedFake) (string, error) {
	var out bytes.Buffer
	in := &installer{Options: Options{Run: f, Root: "/nonexistent-hostrix-test", Out: &out},
		plat: platform.Info{ID: "ubuntu", Family: "debian"}, lockPoll: time.Millisecond, lockWait: 50 * time.Millisecond}
	err := in.packages(context.Background())
	return out.String(), err
}

func TestPackagesWaitForABusyPackageManager(t *testing.T) {
	for name, f := range map[string]*lockedFake{
		"debconf": {match: "debconf-set-selections", stderr: debconfLocked, busy: 3},
		"lists":   {match: "apt-get update", stderr: "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 912 (apt-get)", busy: 3},
		"dpkg":    {match: "mariadb-server", stderr: "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 912 (unattended-upgr)", busy: 3},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := lockStep(f)
			if err != nil {
				t.Fatalf("a temporary lock must not fail the install: %v", err)
			}
			if f.attempts != 4 {
				t.Errorf("attempts = %d, want 4", f.attempts)
			}
			if n := strings.Count(out, "waiting"); n != 1 {
				t.Errorf("want one waiting notice, got %d:\n%s", n, out)
			}
			for _, s := range f.stdin {
				if !strings.Contains(s, "phpmyadmin/dbconfig-install") {
					t.Errorf("every attempt needs the full input, got %q", s)
				}
			}
		})
	}
}

func TestPackagesGiveUpOnAStuckLock(t *testing.T) {
	f := &lockedFake{match: "debconf-set-selections", stderr: debconfLocked, busy: 1 << 30}
	_, err := lockStep(f)
	if err == nil || !strings.Contains(err.Error(), "locked by another process") {
		t.Fatalf("want the lock error, got %v", err)
	}
}

func TestOtherFailuresAreNotRetried(t *testing.T) {
	f := &lockedFake{match: "debconf-set-selections", stderr: "debconf: syntax error", busy: 1 << 30}
	if _, err := lockStep(f); err == nil || f.attempts != 1 {
		t.Errorf("attempts = %d, err = %v", f.attempts, err)
	}
}
