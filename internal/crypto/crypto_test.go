package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSealOpen(t *testing.T) {
	k, _ := GenerateKey()
	blob, err := k.Seal([]byte("secret"), []byte("ctx:1"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := k.Open(blob, []byte("ctx:1"))
	if err != nil || !bytes.Equal(got, []byte("secret")) {
		t.Fatalf("roundtrip failed: %v %q", err, got)
	}
	if _, err := k.Open(blob, []byte("ctx:2")); err == nil {
		t.Error("AAD mismatch must fail")
	}
	blob[len(blob)-1] ^= 1
	if _, err := k.Open(blob, []byte("ctx:1")); err == nil {
		t.Error("tampering must fail")
	}
	other, _ := GenerateKey()
	b2, _ := k.Seal([]byte("x"), nil)
	if _, err := other.Open(b2, nil); err == nil {
		t.Error("wrong key must fail")
	}
}

func TestNoncesDiffer(t *testing.T) {
	k, _ := GenerateKey()
	a, _ := k.Seal([]byte("same"), nil)
	b, _ := k.Seal([]byte("same"), nil)
	if bytes.Equal(a, b) {
		t.Error("two seals of same plaintext must differ")
	}
}

func TestLoadKey(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	k, _ := GenerateKey()
	if err := os.WriteFile(p, k[:], 0o400); err != nil {
		t.Fatal(err)
	}
	got, err := LoadKey(p)
	if err != nil || got != k {
		t.Fatalf("LoadKey: %v", err)
	}
	if runtime.GOOS != "windows" { // Windows has no POSIX modes
		_ = os.Chmod(p, 0o644)
		if _, err := LoadKey(p); err == nil {
			t.Error("world-readable key must be refused")
		}
	}
	short := filepath.Join(dir, "s")
	_ = os.WriteFile(short, []byte("abc"), 0o400)
	if _, err := LoadKey(short); err == nil {
		t.Error("short key must be refused")
	}
}

func TestRandomPassword(t *testing.T) {
	p := RandomPassword(24)
	if len(p) != 24 {
		t.Fatal(len(p))
	}
	if p == RandomPassword(24) {
		t.Error("passwords should differ")
	}
}
