package selfupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		rel, cur string
		want     bool
	}{
		{"0.3.0", "0.2.0", true}, {"0.2.1", "0.2.0", true}, {"1.0.0", "0.9.9", true}, {"0.10.0", "0.9.0", true},
		{"0.3.0", "0.3.0-dev", true}, {"0.3.0", "0.3.0", false}, {"0.2.0", "0.3.0", false}, {"0.2.0", "0.3.0-dev", false},
		{"0.4.0-rc1", "0.3.0", false}, {"junk", "0.3.0", false}, {"0.4.0", "junk", false},
	} {
		if got := Newer(c.rel, c.cur); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.rel, c.cur, got)
		}
	}
}

func TestManifestAndSigners(t *testing.T) {
	sha := strings.Repeat("a", 64)
	if _, err := ParseManifest([]byte(`{"version":"1.2.3","sha256":"` + sha + `","size":10}`)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{}`, `{"version":"1.2.3-dev","sha256":"` + sha + `","size":10}`, `{"version":"../x","sha256":"` + sha + `","size":10}`,
		`{"version":"1.2.3","sha256":"xyz","size":10}`, `{"version":"1.2.3","sha256":"` + sha + `","size":0}`,
	} {
		if _, err := ParseManifest([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if Configured("# ssh-ed25519 commented\n\n") || !Configured(`releases@hostrix namespaces="hostrix-release" ssh-ed25519 AAAA`) {
		t.Error("Configured is wrong")
	}
}

func archive(entries map[string]string, link string) *bytes.Buffer {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for n, c := range entries {
		_ = tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Size: int64(len(c)), Mode: 0o755})
		_, _ = tw.Write([]byte(c))
	}
	if link != "" {
		_ = tw.WriteHeader(&tar.Header{Name: link, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	}
	_ = tw.Close()
	_ = gz.Close()
	return &b
}

func TestExtract(t *testing.T) {
	good := map[string]string{"hostrix-api": "A", "hostrix-agent": "B", "hostrixctl": "C"}
	d := t.TempDir()
	if err := Extract(archive(good, ""), d); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(d, "hostrix-agent")); string(b) != "B" {
		t.Error("content")
	}
	bad := map[string]*bytes.Buffer{
		"missing":   archive(map[string]string{"hostrix-api": "A"}, ""),
		"traversal": archive(map[string]string{"../evil": "A"}, ""),
		"extra":     archive(map[string]string{"hostrix-api": "A", "other": "B"}, ""),
		"symlink":   archive(good, "hostrix-link"),
	}
	for name, a := range bad {
		if err := Extract(a, t.TempDir()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

type fakeRun struct{ calls []string }

func (f *fakeRun) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	f.calls = append(f.calls, c.Bin+" "+strings.Join(c.Args, " "))
	return execx.Result{}, nil
}

func setup(t *testing.T) (*Apply, *fakeRun) {
	root := t.TempDir()
	bin, staged := filepath.Join(root, "bin"), filepath.Join(root, "staged")
	_ = os.MkdirAll(bin, 0o755)
	_ = os.MkdirAll(staged, 0o755)
	for _, n := range Binaries {
		_ = os.WriteFile(filepath.Join(bin, n), []byte("old"), 0o755)
		_ = os.WriteFile(filepath.Join(staged, n), []byte("new"), 0o755)
	}
	db := filepath.Join(root, "panel.db")
	_ = os.WriteFile(db, []byte("db-old"), 0o600)
	f := &fakeRun{}
	return &Apply{Run: f, BinDir: bin, Staged: staged, BackupDir: filepath.Join(root, "backup"), StatusPath: filepath.Join(root, "status.json"),
		DB: db, From: "0.2.0", To: "0.3.0", Sleep: func(time.Duration) {}}, f
}

func read(p string) string { b, _ := os.ReadFile(p); return string(b) }

func TestApplySuccess(t *testing.T) {
	a, f := setup(t)
	a.Healthy = func(context.Context) error { return nil }
	if err := a.Do(context.Background()); err != nil {
		t.Fatal(err)
	}
	if read(filepath.Join(a.BinDir, "hostrix-api")) != "new" || ReadStatus(a.StatusPath).State != "success" {
		t.Error("not installed")
	}
	want := "systemctl stop hostrix-api.service,systemctl stop hostrix-agent.service,systemctl start hostrix-agent.service,systemctl start hostrix-api.service"
	if got := strings.Join(f.calls, ","); got != want {
		t.Errorf("calls: %s", got)
	}
}

func TestApplyRollsBack(t *testing.T) {
	a, _ := setup(t)
	a.Healthy = func(context.Context) error {
		_ = os.WriteFile(a.DB, []byte("db-migrated"), 0o600)
		_ = os.WriteFile(a.DB+"-wal", []byte("new-log"), 0o600)
		return errors.New("did not start")
	}
	if err := a.Do(context.Background()); err == nil {
		t.Fatal("expected failure")
	}
	if read(filepath.Join(a.BinDir, "hostrix-api")) != "old" || read(a.DB) != "db-old" {
		t.Error("not rolled back")
	}
	if _, err := os.Stat(a.DB + "-wal"); !os.IsNotExist(err) {
		t.Error("stale write-ahead log left behind")
	}
	if s := ReadStatus(a.StatusPath); s.State != "failed" || !strings.Contains(s.Message, "rolled back") {
		t.Errorf("status: %+v", s)
	}
}
