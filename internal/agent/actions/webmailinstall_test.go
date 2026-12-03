//go:build linux

package actions

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func webmailSetupEnv(t *testing.T) *webT {
	t.Helper()
	w := mailSetupEnv(t)
	w.Paths.WebmailDir = filepath.Join(w.root, "hostrix-webmail")
	w.Paths.MailDB = filepath.Join(w.root, "mail.db")
	if err := InitMailDB(w.Paths.MailDB); err != nil {
		t.Fatal(err)
	}
	rootFile(t, w, "etc/dovecot/dovecot.conf", "# Managed by Hostrix\n")
	return w
}

func rootFile(t *testing.T, w *webT, name, body string) {
	t.Helper()
	p := filepath.Join(w.Paths.Root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func webmailState(t *testing.T, w *webT) proto.WebmailStatusResult {
	t.Helper()
	out, err := webmailStatus(context.Background(), w.Env, nil)
	if err != nil {
		t.Fatal(err)
	}
	return out.(proto.WebmailStatusResult)
}

func installWebmail(w *webT) error {
	_, err := webmailInstallStart(context.Background(), w.Env, nil)
	return err
}

const webmailRun = "systemd-run --unit=hostrix-webmail-install --collect /usr/local/hostrix/bin/hostrix-agent webmail-install"

func TestWebmailInstallStartRunsItsOwnUnit(t *testing.T) {
	w := webmailSetupEnv(t)
	if s := webmailState(t, w); !s.Supported || s.State != "" {
		t.Fatalf("status: %+v", s)
	}
	if err := installWebmail(w); err != nil {
		t.Fatal(err)
	}
	if w.f.called(webmailRun) != 1 {
		t.Errorf("calls: %v", w.f.calls)
	}
	if s := webmailState(t, w); s.State != "queued" {
		t.Errorf("status: %+v", s)
	}
	if installWebmail(w) == nil {
		t.Error("second install accepted")
	}
	// after a failure it can be tried again, also though the package left its own settings
	_ = WriteInstallState(w.Paths.MailStateDir, WebmailRecord, "failed", "boom")
	rootFile(t, w, "etc/roundcube/config.inc.php", "<?php // Debian's default\n")
	if err := os.Mkdir(w.Paths.WebmailDir, 0o755); err != nil { // the installer had started on it
		t.Fatal(err)
	}
	if err := installWebmail(w); err != nil {
		t.Errorf("retry: %v", err)
	}
	_ = WriteInstallState(w.Paths.MailStateDir, WebmailRecord, "done", "")
	if installWebmail(w) == nil {
		t.Error("installed twice")
	}
}

func TestWebmailInstallRefusals(t *testing.T) {
	for name, prepare := range map[string]func(*webT){
		"unsupported release": func(w *webT) { w.Plat.VersionID = "22.04" },
		"no mail server":      func(w *webT) { _ = os.Remove(w.Paths.MailDB) },
		"someone's Dovecot":   func(w *webT) { rootFile(t, w, "etc/dovecot/dovecot.conf", "protocols = imap\n") },
		"mail still installing": func(w *webT) {
			_ = WriteInstallState(w.Paths.MailStateDir, MailRecord, "installing", "")
		},
		"mail setup failed":   func(w *webT) { _ = WriteInstallState(w.Paths.MailStateDir, MailRecord, "failed", "x") },
		"someone's Roundcube": func(w *webT) { rootFile(t, w, "etc/roundcube/config.inc.php", "<?php // theirs\n") },
	} {
		w := webmailSetupEnv(t)
		prepare(w)
		if installWebmail(w) == nil || w.f.called("systemd-run") != 0 {
			t.Errorf("%s: accepted, calls %v", name, w.f.calls)
		}
	}
}

func TestWebmailStatusReportsDeadInstallAsFailed(t *testing.T) {
	w := webmailSetupEnv(t)
	rootFile(t, w, "x", "")
	_ = os.MkdirAll(w.Paths.MailStateDir, 0o700)
	_ = os.WriteFile(filepath.Join(w.Paths.MailStateDir, "webmail.json"), []byte(`{"state":"installing","time":"2020-01-01T00:00:00Z"}`), 0o600)
	w.Run = stoppedUnits{w.f}
	if s := webmailState(t, w); s.State != "failed" {
		t.Errorf("status: %+v", s)
	}
}

// after the mail server from the panel, webmail follows in its own unit
func TestQueueWebmail(t *testing.T) {
	w := webmailSetupEnv(t)
	if err := QueueWebmail(context.Background(), w.f, w.Paths); err != nil {
		t.Fatal(err)
	}
	if w.f.called(webmailRun) != 1 || webmailState(t, w).State != "queued" {
		t.Errorf("calls: %v", w.f.calls)
	}
}

// a recorded failure does not make somebody else's Roundcube ours
func TestWebmailRetryLeavesForeignRoundcubeAlone(t *testing.T) {
	w := webmailSetupEnv(t)
	_ = WriteInstallState(w.Paths.MailStateDir, WebmailRecord, "failed", "Roundcube was left alone")
	rootFile(t, w, "etc/roundcube/config.inc.php", "<?php // mine\n")
	if installWebmail(w) == nil || w.f.called(webmailRun) != 0 {
		t.Errorf("calls: %v", w.f.calls)
	}
}
