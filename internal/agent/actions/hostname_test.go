package actions

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func hostEnv(t *testing.T, hosts string) *webT {
	w := newWebEnv(t)
	if err := os.MkdirAll(filepath.Join(w.root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"hostname": "ubuntu\n", "hosts": hosts} {
		if err := os.WriteFile(filepath.Join(w.root, "etc", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

func readEtc(t *testing.T, w *webT, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(w.root, "etc", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func setHost(t *testing.T, w *webT, name string) error {
	_, err := hostnameSet(context.Background(), w.Env, raw(t, proto.Hostname{Name: name}))
	return err
}

func TestHostnameSet(t *testing.T) {
	for _, tc := range []struct{ before, after string }{
		{"127.0.0.1 localhost\n127.0.1.1 ubuntu\n::1 localhost\n", "127.0.0.1 localhost\n127.0.1.1\tserver.example.com server\n::1 localhost\n"},
		{"127.0.0.1 localhost\n::1 localhost\n", "127.0.0.1 localhost\n127.0.1.1\tserver.example.com server\n::1 localhost\n"},
		{"", "127.0.1.1\tserver.example.com server\n"},
	} {
		w := hostEnv(t, tc.before)
		if err := setHost(t, w, "server.example.com"); err != nil {
			t.Fatal(err)
		}
		if w.f.called("hostnamectl set-hostname server.example.com") != 1 {
			t.Errorf("calls: %v", w.f.calls)
		}
		if got := readEtc(t, w, "hosts"); got != tc.after {
			t.Errorf("hosts = %q, want %q", got, tc.after)
		}
		if _, err := os.Stat(filepath.Join(w.root, "etc/cloud")); !os.IsNotExist(err) {
			t.Error("cloud-init folder created on a server without cloud-init")
		}
	}
}

func TestHostnameSetKeepsCloudInitFromUndoingIt(t *testing.T) {
	w := hostEnv(t, "127.0.0.1 localhost\n")
	dir := filepath.Join(w.root, "etc/cloud/cloud.cfg.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := setHost(t, w, "server.example.com"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "99-hostrix-hostname.cfg"))
	if err != nil || !strings.Contains(string(b), "preserve_hostname: true") || !strings.Contains(string(b), "manage_etc_hosts: false") {
		t.Errorf("cloud-init: %q %v", b, err)
	}
}

func TestHostnameSetRefusalsAndFailure(t *testing.T) {
	const hosts = "127.0.0.1 localhost\n"
	w := hostEnv(t, hosts)
	long := strings.Repeat("a", 60) + ".com.uk"
	for _, bad := range []string{"", "ubuntu", "a b.com", "1.2.3.4", "x_y.example.com", "-a.example.com", "server.example.com\nx", "server.example.com.", "Server.example.com", long} {
		if setHost(t, w, bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if len(w.f.calls) != 0 {
		t.Errorf("refused names ran something: %v", w.f.calls)
	}
	w.f.failOn = "hostnamectl"
	if setHost(t, w, "server.example.com") == nil {
		t.Error("failure not reported")
	}
	if got := readEtc(t, w, "hosts"); got != hosts {
		t.Errorf("hosts changed: %q", got)
	}
}

func TestHostnameGet(t *testing.T) {
	w := hostEnv(t, "")
	out, err := hostnameGet(context.Background(), w.Env, nil)
	if err != nil || out.(proto.Hostname).Name != "ubuntu" {
		t.Fatalf("%v %v", out, err)
	}
}
