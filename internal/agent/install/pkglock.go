package install

import (
	"context"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
)

// A freshly booted server usually runs apt on its own for several minutes (cloud-init,
// apt-daily, unattended-upgrades). The installer waits for it instead of failing.
const (
	defaultLockPoll = 5 * time.Second
	defaultLockWait = 15 * time.Minute
)

// lockMessages are what apt, dpkg and debconf print (with LANG=C) when another process holds a lock.
var lockMessages = []string{"is locked by another process", "Could not get lock", "Unable to acquire the dpkg frontend lock"}

func lockHeld(res execx.Result) bool {
	if res.Code == 0 {
		return false
	}
	for _, m := range lockMessages {
		if strings.Contains(res.Stderr, m) {
			return true
		}
	}
	return false
}

// runUnlocked runs a package manager command, repeating it while a package lock is held.
// stdin is passed as a string so that every attempt receives all of it.
func (in *installer) runUnlocked(ctx context.Context, c execx.Cmd, stdin string) (execx.Result, error) {
	poll, wait := in.lockPoll, in.lockWait
	if poll == 0 {
		poll = defaultLockPoll
	}
	if wait == 0 {
		wait = defaultLockWait
	}
	deadline := time.Now().Add(wait)
	for noticed := false; ; {
		if stdin != "" {
			c.Stdin = strings.NewReader(stdin)
		}
		res, err := in.Run.Run(ctx, c)
		if err != nil || !lockHeld(res) || time.Now().After(deadline) {
			return res, err
		}
		if !noticed {
			in.p("      another process is using the package manager (usually automatic updates); waiting up to %s", wait)
			noticed = true
		}
		select {
		case <-ctx.Done():
			return res, ctx.Err()
		case <-time.After(poll):
		}
	}
}
