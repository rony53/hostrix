package txn

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFileTxRestoresAndRemoves(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "a.conf")
	fresh := filepath.Join(dir, "b.conf")
	_ = os.WriteFile(existing, []byte("old"), 0o644)

	tx := &Tx{}
	if err := WriteFileTx(tx, existing, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileTx(tx, fresh, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(existing); string(b) != "new" {
		t.Fatal("write did not apply")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(existing); string(b) != "old" {
		t.Errorf("existing file not restored: %q", b)
	}
	if _, err := os.Stat(fresh); !os.IsNotExist(err) {
		t.Error("new file must be removed on rollback")
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".hostrix-*"))
	if len(left) != 0 {
		t.Errorf("temp files left behind: %v", left)
	}
}

func TestRollbackOrderAndErrors(t *testing.T) {
	var order []int
	tx := &Tx{}
	tx.OnRollback(func() error { order = append(order, 1); return nil })
	tx.OnRollback(func() error { order = append(order, 2); return errors.New("boom") })
	tx.OnRollback(func() error { order = append(order, 3); return nil })
	err := tx.Rollback()
	if err == nil || len(order) != 3 || order[0] != 3 || order[2] != 1 {
		t.Errorf("order=%v err=%v (must run all, newest first, and report failures)", order, err)
	}
}

func TestJournalHasNoSecrets(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.jsonl")
	j := NewJournal(p)
	if err := j.Append(JournalEntry{ID: "1", Action: "account.create", ArgsHash: HashArgs([]byte(`{"password":"hunter2"}`)), OK: true}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if string(b) == "" || contains(string(b), "hunter2") {
		t.Errorf("journal leaked args: %s", b)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
