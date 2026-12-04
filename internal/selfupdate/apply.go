package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
)

// Apply swaps verified, already unpacked binaries into place and restarts the panel. It runs in
// its own transient systemd unit (the agent cannot replace and restart itself from inside its
// sandbox). If the new version does not come up, binaries and the panel database are restored.
type Apply struct {
	Run        execx.Runner
	BinDir     string // /usr/local/hostrix/bin
	Staged     string // directory holding the new binaries
	BackupDir  string
	StatusPath string
	DB         string // panel database; backed up because a new version may migrate it
	From, To   string
	Healthy    func(ctx context.Context) error // nil error once the new panel is serving
	Sleep      func(time.Duration)
}

func (a *Apply) status(state, msg string) {
	_ = WriteStatus(a.StatusPath, Status{State: state, From: a.From, To: a.To, Message: msg, Time: time.Now().UTC().Format(time.RFC3339)})
}

func (a *Apply) systemctl(ctx context.Context, op, unit string) error {
	res, err := a.Run.Run(ctx, execx.Cmd{Bin: "systemctl", Args: []string{op, unit}, Timeout: 90 * time.Second})
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("systemctl %s %s: %s", op, unit, res.Stderr)
	}
	return nil
}

func (a *Apply) stop(ctx context.Context) error {
	return errors.Join(a.systemctl(ctx, "stop", "hostrix-api.service"), a.systemctl(ctx, "stop", "hostrix-agent.service"))
}

func (a *Apply) start(ctx context.Context) error {
	if err := a.systemctl(ctx, "start", "hostrix-agent.service"); err != nil {
		return err
	}
	return a.systemctl(ctx, "start", "hostrix-api.service")
}

// copyFile writes src to a temporary file next to dst and renames it over dst, so a running
// binary is never modified in place.
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	tmp := dst + ".new"
	_ = os.Remove(tmp)
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Chmod(mode)
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

var dbSuffixes = []string{"", "-wal", "-shm"}

func (a *Apply) backup() error {
	if err := os.RemoveAll(a.BackupDir); err != nil {
		return err
	}
	if err := os.MkdirAll(a.BackupDir, 0o700); err != nil {
		return err
	}
	for _, n := range Binaries {
		if err := copyFile(filepath.Join(a.BinDir, n), filepath.Join(a.BackupDir, n), 0o755); err != nil {
			return fmt.Errorf("back up %s: %w", n, err)
		}
	}
	for _, s := range dbSuffixes {
		err := copyFile(a.DB+s, filepath.Join(a.BackupDir, "panel.db"+s), 0o600)
		if err != nil && (s == "" || !errors.Is(err, os.ErrNotExist)) {
			return fmt.Errorf("back up database: %w", err)
		}
	}
	return nil
}

// overwrite keeps the owner and mode of an existing destination (the database belongs to the
// unprivileged API user).
func overwrite(src, dst, ownerRef string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, b, 0o600); err != nil { //nolint:gosec // G703: the destination is built from the updater's own paths
		return err
	}
	return chownLike(dst, ownerRef)
}

func (a *Apply) restore() error {
	var errs []error
	for _, n := range Binaries {
		errs = append(errs, copyFile(filepath.Join(a.BackupDir, n), filepath.Join(a.BinDir, n), 0o755))
	}
	for _, s := range dbSuffixes {
		src := filepath.Join(a.BackupDir, "panel.db"+s)
		if _, err := os.Stat(src); err != nil {
			if s != "" {
				_ = os.Remove(a.DB + s) // a log written by the new version must not be replayed
			}
			continue
		}
		errs = append(errs, overwrite(src, a.DB+s, a.DB))
	}
	return errors.Join(errs...)
}

// Do performs the update.
func (a *Apply) Do(ctx context.Context) error {
	if a.Sleep == nil {
		a.Sleep = time.Sleep
	}
	a.status("running", "installing")
	a.Sleep(3 * time.Second) // let the API answer the request that started the update
	if err := a.stop(ctx); err != nil {
		_ = a.start(ctx)
		a.status("failed", "could not stop the panel: "+err.Error())
		return err
	}
	if err := a.backup(); err != nil {
		_ = a.start(ctx)
		a.status("failed", err.Error()+" (nothing was changed)")
		return err
	}
	err := func() error {
		for _, n := range Binaries {
			if err := copyFile(filepath.Join(a.Staged, n), filepath.Join(a.BinDir, n), 0o755); err != nil {
				return fmt.Errorf("install %s: %w", n, err)
			}
		}
		if err := a.start(ctx); err != nil {
			return err
		}
		return a.Healthy(ctx)
	}()
	if err == nil {
		a.status("success", "updated")
		return nil
	}
	_ = a.stop(ctx)
	if rerr := errors.Join(a.restore(), a.start(ctx)); rerr != nil {
		a.status("failed", fmt.Sprintf("%v; ROLLBACK ALSO FAILED: %v (backup in %s)", err, rerr, a.BackupDir))
		return errors.Join(err, rerr)
	}
	a.status("failed", err.Error()+" (rolled back to the previous version)")
	return err
}
