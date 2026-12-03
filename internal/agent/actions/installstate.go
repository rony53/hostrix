package actions

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
)

// Progress of installations that run in their own systemd unit (PHP versions, mail server).

type installState struct {
	State   string    `json:"state"`
	Message string    `json:"message"`
	Time    time.Time `json:"time"`
}

func installStatePath(dir, name string) string { return filepath.Join(dir, name+".json") }

// WriteInstallState records the progress of one installation; state "" removes the record.
func WriteInstallState(dir, name, state, message string) error {
	p := installStatePath(dir, name)
	if state == "" {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := ensureDir(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(installState{State: state, Message: message, Time: time.Now().UTC()})
	if err != nil {
		return err
	}
	if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// installProgress reads a record; a queued or running one whose unit is gone has failed.
func (e *Env) installProgress(ctx context.Context, dir, name, unit string) (state, message string) {
	read := func() (installState, bool) {
		var s installState
		b, err := os.ReadFile(installStatePath(dir, name))
		return s, err == nil && json.Unmarshal(b, &s) == nil
	}
	s, ok := read()
	if !ok {
		return "", ""
	}
	if s.State != "queued" && s.State != "installing" {
		return s.State, s.Message
	}
	res, err := e.Run.Run(ctx, execx.Cmd{Bin: "systemctl", Args: []string{"is-active", unit + ".service"}})
	if (err == nil && (res.Code == 0 || strings.TrimSpace(res.Stdout) == "activating")) || time.Since(s.Time) <= 10*time.Second {
		return s.State, s.Message
	}
	// it may have finished between reading the record and asking about the unit
	if s, ok = read(); !ok {
		return "", ""
	}
	if s.State == "queued" || s.State == "installing" {
		return "failed", "the installer stopped before finishing; try again"
	}
	return s.State, s.Message
}
