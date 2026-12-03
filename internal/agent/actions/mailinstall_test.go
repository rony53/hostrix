package actions

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func mailSetupEnv(t *testing.T) *webT {
	w := newWebEnv(t)
	w.Paths.MailStateDir = filepath.Join(w.root, "mailsetup")
	w.Paths.BinDir = "/usr/local/hostrix/bin"
	w.Plat.ID, w.Plat.VersionID = "ubuntu", "24.04"
	return w
}

func mailState(t *testing.T, w *webT) proto.MailStatusResult {
	t.Helper()
	out, err := mailStatus(context.Background(), w.Env, nil)
	if err != nil {
		t.Fatal(err)
	}
	return out.(proto.MailStatusResult)
}

func installMail(w *webT, t *testing.T, host string) error {
	_, err := mailInstallStart(context.Background(), w.Env, raw(t, proto.MailInstallArgs{Host: host}))
	return err
}

func TestMailInstallStartsAUnit(t *testing.T) {
	w := mailSetupEnv(t)
	if s := mailState(t, w); !s.Supported || s.State != "" {
		t.Fatalf("status: %+v", s)
	}
	if err := installMail(w, t, "mail.example.com"); err != nil {
		t.Fatal(err)
	}
	if w.f.called("systemd-run --unit=hostrix-mail-install --collect /usr/local/hostrix/bin/hostrix-agent mail-install --host mail.example.com") != 1 {
		t.Errorf("calls: %v", w.f.calls)
	}
	if s := mailState(t, w); s.State != "queued" {
		t.Errorf("status: %+v", s)
	}
	if err := installMail(w, t, "mail.example.com"); err == nil {
		t.Error("second install accepted")
	}
}

func TestMailInstallRefusals(t *testing.T) {
	w := mailSetupEnv(t)
	for _, h := range []string{"", "vmi3403246", "example.com", "mail.example.com\nrelay", "Mail.Example.com", "mail.example.com."} {
		if installMail(w, t, h) == nil {
			t.Errorf("%q accepted", h)
		}
	}
	w.Plat.VersionID = "26.04"
	if installMail(w, t, "mail.example.com") == nil || mailState(t, w).Supported {
		t.Error("unsupported release accepted")
	}
	if w.f.called("systemd-run") != 0 {
		t.Errorf("calls: %v", w.f.calls)
	}
}

// someone's own mail setup is never overwritten
func TestMailInstallKeepsAForeignPostfix(t *testing.T) {
	w := mailSetupEnv(t)
	cf := filepath.Join(w.Paths.Root, "etc/postfix/main.cf")
	_ = os.MkdirAll(filepath.Dir(cf), 0o755)
	_ = os.WriteFile(cf, []byte("myhostname = their.own.host\n"), 0o644)
	if installMail(w, t, "mail.example.com") == nil {
		t.Fatal("accepted")
	}
	// after our own failed attempt the package's default file is there: a retry must work
	_ = WriteInstallState(w.Paths.MailStateDir, mailRecord, "failed", "boom")
	if err := installMail(w, t, "mail.example.com"); err != nil {
		t.Errorf("retry: %v", err)
	}
}

func TestMailInstallStoppedUnitShowsFailed(t *testing.T) {
	w := mailSetupEnv(t)
	_ = os.MkdirAll(w.Paths.MailStateDir, 0o700)
	_ = os.WriteFile(filepath.Join(w.Paths.MailStateDir, "mail.json"), []byte(`{"state":"installing","time":"2020-01-01T00:00:00Z"}`), 0o600)
	w.Run = stoppedUnits{w.f}
	if s := mailState(t, w); s.State != "failed" {
		t.Errorf("status: %+v", s)
	}
}

func TestMailStateIsOutsideTheAPIUsersDirectory(t *testing.T) {
	if d := DefaultPaths().MailStateDir; d != "/var/lib/hostrix-mail-setup" {
		t.Errorf("state dir: %q", d)
	}
}

// installing mail rewrites Redis and Dovecot and replaces any other mail program: refuse instead
func TestMailInstallRefusesSoftwareAlreadyInUse(t *testing.T) {
	for file, body := range map[string]string{
		"etc/redis/redis.conf":     "port 6379\n",
		"etc/dovecot/dovecot.conf": "protocols = imap\n",
		"usr/sbin/sendmail":        "another mail program",
	} {
		w := mailSetupEnv(t)
		p := filepath.Join(w.Paths.Root, file)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(body), 0o644)
		if installMail(w, t, "mail.example.com") == nil {
			t.Errorf("%s: accepted", file)
		}
	}
	w := mailSetupEnv(t)
	p := filepath.Join(w.Paths.Root, "etc/redis/redis.conf")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	_ = os.WriteFile(p, []byte("port 6379\n# Managed by Hostrix: no TCP port\nport 0\n"), 0o644)
	if err := installMail(w, t, "mail.example.com"); err != nil {
		t.Errorf("our own redis refused: %v", err)
	}
}
