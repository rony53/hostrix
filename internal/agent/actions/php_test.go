package actions

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/proto"
)

func phpEnv(t *testing.T) *webT {
	w := newWebEnv(t)
	w.Paths.PHPStateDir = filepath.Join(w.root, "phpstate")
	w.Paths.BinDir = "/usr/local/hostrix/bin"
	return w
}

func catalog(t *testing.T, w *webT) map[string]proto.PHPItem {
	t.Helper()
	out, err := phpCatalog(context.Background(), w.Env, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]proto.PHPItem{}
	for _, i := range out.(proto.PHPCatalogResult).Items {
		m[i.Version] = i
	}
	return m
}

func TestPHPInstallStartsAUnitAndReportsState(t *testing.T) {
	w := phpEnv(t)
	if c := catalog(t, w); len(c) != 10 || !c["8.3"].Installed || c["8.4"].Installed {
		t.Fatalf("catalog: %+v", c)
	}
	if _, err := phpInstall(context.Background(), w.Env, raw(t, proto.PHPInstallArgs{Version: "8.4"})); err != nil {
		t.Fatal(err)
	}
	if w.f.called("systemd-run --unit=hostrix-php-install-8.4 --collect /usr/local/hostrix/bin/hostrix-agent php-install --version 8.4") != 1 {
		t.Errorf("calls: %v", w.f.calls)
	}
	if s := catalog(t, w)["8.4"].State; s != "queued" {
		t.Errorf("state %q", s)
	}
	if _, err := phpInstall(context.Background(), w.Env, raw(t, proto.PHPInstallArgs{Version: "8.4"})); err == nil {
		t.Error("second install of a queued version accepted")
	}
}

func TestPHPInstallRefusals(t *testing.T) {
	w := phpEnv(t)
	for _, v := range []string{"8.3" /* already there */, "5.6", "8.4; id"} {
		if _, err := phpInstall(context.Background(), w.Env, raw(t, proto.PHPInstallArgs{Version: v})); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	if w.f.called("systemd-run") != 0 {
		t.Errorf("calls: %v", w.f.calls)
	}
	w.Plat.ID = "debian"
	if _, err := phpInstall(context.Background(), w.Env, raw(t, proto.PHPInstallArgs{Version: "8.4"})); err == nil {
		t.Error("non-Ubuntu accepted")
	}
}

// the installer was killed or the server rebooted: do not show "installing" forever
func TestPHPInstallStoppedUnitShowsFailed(t *testing.T) {
	w := phpEnv(t)
	_ = os.MkdirAll(w.Paths.PHPStateDir, 0o700)
	_ = os.WriteFile(filepath.Join(w.Paths.PHPStateDir, "8.4.json"), []byte(`{"state":"installing","time":"2020-01-01T00:00:00Z"}`), 0o600)
	w.Run = stoppedUnits{w.f}
	if i := catalog(t, w)["8.4"]; i.State != "failed" {
		t.Errorf("item: %+v", i)
	}
}

type stoppedUnits struct{ f *fakeRunner }

func (s stoppedUnits) Run(ctx context.Context, c execx.Cmd) (execx.Result, error) {
	if c.Bin == "systemctl" && len(c.Args) > 0 && c.Args[0] == "is-active" {
		return execx.Result{Code: 3, Stdout: "inactive\n"}, nil
	}
	return s.f.Run(ctx, c)
}

// a version is offered to domains only once its installation has finished
func TestUnfinishedPHPVersionIsNotOffered(t *testing.T) {
	w := phpEnv(t)
	offered := func() []string {
		out, err := phpVersions(context.Background(), w.Env, nil)
		if err != nil {
			t.Fatal(err)
		}
		return out.(proto.PHPVersionsResult).Versions
	}
	if !slices.Contains(offered(), "8.3") {
		t.Fatalf("offered: %v", offered())
	}
	_ = WriteInstallState(w.Paths.PHPStateDir, "8.3", "failed", "boom")
	if slices.Contains(offered(), "8.3") {
		t.Errorf("half-installed version offered: %v", offered())
	}
}

// /var/lib/hostrix belongs to the API user, who could swap anything below it for a link
func TestPHPStateIsOutsideTheAPIUsersDirectory(t *testing.T) {
	if d := DefaultPaths().PHPStateDir; strings.HasPrefix(d, "/var/lib/hostrix/") || d == "" {
		t.Errorf("state dir: %q", d)
	}
}

// killed after apt had unpacked the packages: still a failure, and it can be tried again
func TestKilledInstallWithPackagesPresentCanBeRetried(t *testing.T) {
	w := phpEnv(t)
	_ = os.MkdirAll(w.Paths.PHPStateDir, 0o700)
	_ = os.WriteFile(filepath.Join(w.Paths.PHPStateDir, "8.3.json"), []byte(`{"state":"installing","time":"2020-01-01T00:00:00Z"}`), 0o600)
	w.Run = stoppedUnits{w.f}
	if i := catalog(t, w)["8.3"]; i.State != "failed" || i.Installed {
		t.Fatalf("item: %+v", i)
	}
	if _, err := phpInstall(context.Background(), w.Env, raw(t, proto.PHPInstallArgs{Version: "8.3"})); err != nil {
		t.Errorf("retry refused: %v", err)
	}
}
