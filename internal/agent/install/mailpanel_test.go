package install

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/agent/platform"
)

func runMail(t *testing.T, f *aptFake, host string, plat platform.Info) error {
	t.Helper()
	return InstallMail(context.Background(), MailOptions{Run: f, Root: t.TempDir(), Host: host, Plat: plat})
}

var noble = platform.Info{ID: "ubuntu", VersionID: "24.04", Family: "debian"}

var mailUnits = []string{"postfix.service", "postfix@.service", "dovecot.service", "rspamd.service", "redis-server.service"}

func held(root, unit string) bool {
	b, err := os.ReadFile(filepath.Join(root, "etc/systemd/system", unit+".d", "hostrix-setup.conf"))
	return err == nil && strings.Contains(string(b), "ConditionPathExists=")
}

// records whether the mail units were already held back when package work began
type holdFake struct {
	aptFake
	root     string
	unheldAt []string
}

func (f *holdFake) Run(ctx context.Context, c execx.Cmd) (execx.Result, error) {
	if c.Bin == "dpkg" || c.Bin == "apt-get" {
		for _, u := range mailUnits {
			if !held(f.root, u) {
				f.unheldAt = append(f.unheldAt, c.Bin+" "+u)
			}
		}
	}
	return f.aptFake.Run(ctx, c)
}

// a failed setup reports why, no half-configured mail service can start, and nothing else is blocked
func TestInstallMailFailure(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "usr/sbin"), 0o755)
	f := &holdFake{root: root, aptFake: aptFake{failOn: "postfix-sqlite"}}
	if err := InstallMail(context.Background(), MailOptions{Run: f, Root: root, Host: "mail.example.com", Plat: noble}); err == nil {
		t.Fatal("no error")
	}
	if p := f.pos("dpkg --force-confold --configure -a"); p < 0 || p > f.pos("apt-get") {
		t.Errorf("order: %v", f.calls)
	}
	if len(f.unheldAt) != 0 {
		t.Errorf("services free to start during: %v", f.unheldAt)
	}
	for _, u := range mailUnits {
		if !held(root, u) {
			t.Errorf("%s can start after the failure", u)
		}
	}
	if !f.ran("DPkg::Lock::Timeout") || !f.ran("--no-remove") || !f.ran("systemctl disable --now postfix.service dovecot.service rspamd.service redis-server.service") {
		t.Errorf("calls: %v", f.calls)
	}
	// the ban on every service start would also stop the restarts of nginx, PHP and MariaDB
	if _, err := os.Stat(filepath.Join(root, "usr/sbin/policy-rc.d")); !os.IsNotExist(err) {
		t.Error("policy-rc.d written")
	}
}

func TestMailUnitsAreReleased(t *testing.T) {
	root := t.TempDir()
	in := &installer{Options: Options{Run: &aptFake{}, Root: root}, plat: noble}
	if err := in.holdMailUnits(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := in.releaseMailUnits(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, u := range mailUnits {
		if held(root, u) {
			t.Errorf("%s still held", u)
		}
	}
}

func TestInstallMailRefusals(t *testing.T) {
	for _, c := range []struct {
		host string
		plat platform.Info
	}{{"example.com", noble}, {"mail.example.com\n", noble}, {"mail.example.com", platform.Info{ID: "debian", VersionID: "13", Family: "debian"}}} {
		f := &aptFake{}
		if err := runMail(t, f, c.host, c.plat); err == nil || len(f.calls) != 0 {
			t.Errorf("%q %s: %v %v", c.host, c.plat.ID, err, f.calls)
		}
	}
}
