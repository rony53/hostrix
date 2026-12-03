package install

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/platform"
)

// aptFake fails every apt-get call whose arguments contain failOn, the way apt reports a conflict.
type aptFake struct {
	failOn string
	calls  []string
}

func (f *aptFake) Run(_ context.Context, c execx.Cmd) (execx.Result, error) {
	line := c.Bin + " " + strings.Join(c.Args, " ")
	f.calls = append(f.calls, line)
	if f.failOn != "" && strings.Contains(line, f.failOn) {
		return execx.Result{Code: 100, Stdout: "The following packages have unmet dependencies:\n npm : Depends: node-cacache but it is not going to be installed\n",
			Stderr: "E: Unable to correct problems, you have held broken packages."}, nil
	}
	return execx.Result{}, nil
}

func (f *aptFake) ran(part string) bool {
	for _, c := range f.calls {
		if strings.Contains(c, part) {
			return true
		}
	}
	return false
}

func packageStep(t *testing.T, f *aptFake, present ...string) (string, error) {
	t.Helper()
	root := t.TempDir()
	for _, p := range present {
		full := filepath.Join(root, "usr", "bin", p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	in := &installer{Options: Options{Run: f, Root: root, Out: &out}, plat: platform.Info{ID: "ubuntu", Family: "debian"}}
	err := in.packages(context.Background())
	return out.String(), err
}

func TestNodeConflictDoesNotStopTheInstall(t *testing.T) {
	f := &aptFake{failOn: "nodejs"}
	out, err := packageStep(t, f)
	if err != nil {
		t.Fatalf("optional packages must not fail the step: %v", err)
	}
	if !strings.Contains(out, "WARNING") || !strings.Contains(out, "node-cacache") {
		t.Errorf("the warning must show apt's explanation:\n%s", out)
	}
	if !f.ran("install -y git") || !f.ran("install -y nodejs npm") {
		t.Errorf("calls: %v", f.calls)
	}
}

func TestExistingNodeAndGitAreLeftAlone(t *testing.T) {
	f := &aptFake{}
	if _, err := packageStep(t, f, "git", "node", "npm"); err != nil {
		t.Fatal(err)
	}
	if f.ran("nodejs") || f.ran(" npm") || f.ran(" git") {
		t.Errorf("present programs were reinstalled: %v", f.calls)
	}
}

func TestRequiredPackageFailureExplainsItself(t *testing.T) {
	_, err := packageStep(t, &aptFake{failOn: "mariadb-server"})
	if err == nil || !strings.Contains(err.Error(), "node-cacache") || !strings.Contains(err.Error(), "held broken packages") {
		t.Errorf("error lacks apt's explanation: %v", err)
	}
}

func TestLaravelToolsAreInstalled(t *testing.T) {
	f := &aptFake{}
	if _, err := packageStep(t, f); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"composer", "unzip", "php-bcmath", "php-sqlite3"} {
		if !f.ran(p) {
			t.Errorf("%s not installed: %v", p, f.calls)
		}
	}
}

func TestComposerFailureDoesNotStopTheInstall(t *testing.T) {
	f := &aptFake{failOn: "composer"}
	out, err := packageStep(t, f)
	if err != nil || !strings.Contains(out, "Composer") {
		t.Errorf("err=%v out=%s", err, out)
	}
}
