package install

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/hostrix/hostrix/internal/agent/platform"
)

func runMail(t *testing.T, f *aptFake, host string, plat platform.Info) (string, error) {
	t.Helper()
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "usr/sbin"), 0o755)
	return root, InstallMail(context.Background(), MailOptions{Run: f, Root: root, Host: host, Plat: plat})
}

var noble = platform.Info{ID: "ubuntu", VersionID: "24.04", Family: "debian"}

// a failed setup reports why and leaves nothing running or blocking later package work
func TestInstallMailFailure(t *testing.T) {
	f := &aptFake{failOn: "postfix-sqlite"}
	root, err := runMail(t, f, "mail.example.com", noble)
	if err == nil {
		t.Fatal("no error")
	}
	if p := f.pos("dpkg --force-confold --configure -a"); p < 0 || p > f.pos("apt-get") {
		t.Errorf("order: %v", f.calls)
	}
	if !f.ran("DPkg::Lock::Timeout") || !f.ran("systemctl disable --now postfix.service dovecot.service rspamd.service") {
		t.Errorf("calls: %v", f.calls)
	}
	if _, err := os.Stat(filepath.Join(root, "usr/sbin/policy-rc.d")); !os.IsNotExist(err) {
		t.Error("policy-rc.d left behind")
	}
}

func TestInstallMailRefusals(t *testing.T) {
	for _, c := range []struct {
		host string
		plat platform.Info
	}{{"example.com", noble}, {"mail.example.com\n", noble}, {"mail.example.com", platform.Info{ID: "debian", VersionID: "13", Family: "debian"}}} {
		f := &aptFake{}
		if _, err := runMail(t, f, c.host, c.plat); err == nil || len(f.calls) != 0 {
			t.Errorf("%q %s: %v %v", c.host, c.plat.ID, err, f.calls)
		}
	}
}
