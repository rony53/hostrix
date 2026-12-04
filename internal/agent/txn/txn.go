// Package txn provides the building blocks of rollback-safe changes: an undo stack,
// atomic file writes with automatic restore, per-resource locks and the append-only journal.
package txn

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Tx collects undo functions; Rollback runs them in reverse order and reports failures.
type Tx struct{ undos []func() error }

// OnRollback registers an undo step.
func (t *Tx) OnRollback(fn func() error) { t.undos = append(t.undos, fn) }

// Rollback executes undo steps newest-first. It never stops early: it returns every failure.
func (t *Tx) Rollback() error {
	var errs []error
	for i := len(t.undos) - 1; i >= 0; i-- {
		if err := t.undos[i](); err != nil {
			errs = append(errs, err)
		}
	}
	t.undos = nil
	return errors.Join(errs...)
}

// WriteFileAtomic writes data to path via temp file + fsync + rename in the same directory.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".hostrix-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Chmod(mode); err != nil && !isWindowsChmod(err) {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

func isWindowsChmod(error) bool { return filepath.Separator == '\\' }

// WriteFileTx atomically writes a file and registers an undo that restores the previous
// content (or removes the file if it did not exist).
func WriteFileTx(t *Tx, path string, data []byte, mode os.FileMode) error {
	old, readErr := os.ReadFile(path)
	existed := readErr == nil
	if readErr != nil && !os.IsNotExist(readErr) {
		return readErr
	}
	if err := WriteFileAtomic(path, data, mode); err != nil {
		return err
	}
	t.OnRollback(func() error {
		if existed {
			return WriteFileAtomic(path, old, mode)
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	})
	return nil
}

// RemoveFileTx deletes a file and registers an undo that restores it. Missing files are a no-op.
func RemoveFileTx(t *Tx, path string) error {
	old, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	st, _ := os.Stat(path)
	mode := os.FileMode(0o644)
	if st != nil {
		mode = st.Mode().Perm()
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	t.OnRollback(func() error { return WriteFileAtomic(path, old, mode) })
	return nil
}

// Locks serialises operations per resource key (e.g. "account:alice").
type Locks struct {
	mu sync.Mutex
	m  map[string]*sync.Mutex
}

// Lock acquires the lock for key and returns the unlock function.
func (l *Locks) Lock(key string) func() {
	l.mu.Lock()
	if l.m == nil {
		l.m = map[string]*sync.Mutex{}
	}
	k, ok := l.m[key]
	if !ok {
		k = &sync.Mutex{}
		l.m[key] = k
	}
	l.mu.Unlock()
	k.Lock()
	return k.Unlock
}

// Journal is the agent's own append-only action log (JSON lines). Args are stored as a hash,
// never in clear, so secrets cannot leak into it.
type Journal struct {
	mu   sync.Mutex
	path string
}

func NewJournal(path string) *Journal { return &Journal{path: path} }

type JournalEntry struct {
	Time     string `json:"time"`
	ID       string `json:"id"`
	Action   string `json:"action"`
	ActorID  int64  `json:"actor_id"`
	Actor    string `json:"actor"`
	Role     string `json:"role"`
	PeerUID  uint32 `json:"peer_uid"`
	ArgsHash string `json:"args_sha256"`
	OK       bool   `json:"ok"`
	Code     string `json:"code,omitempty"`
}

// HashArgs returns a short fingerprint of the raw args.
func HashArgs(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:8])
}

func (j *Journal) Append(e JournalEntry) error {
	if j == nil || j.path == "" {
		return nil
	}
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	f, err := os.OpenFile(j.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	return f.Sync()
}
