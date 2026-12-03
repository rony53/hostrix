package actions

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/certs"
	"github.com/hostrix/hostrix/internal/proto"
)

// serviceRunner answers the two questions the certificate actions ask and records everything.
type serviceRunner struct {
	*fakeRunner
	mailHost string
}

func (r serviceRunner) Run(ctx context.Context, c execx.Cmd) (execx.Result, error) {
	res, err := r.fakeRunner.Run(ctx, c)
	switch {
	case res.Code != 0 && c.Bin != "getent":
	case c.Bin == "getent" && c.Args[0] == "group":
		return execx.Result{Stdout: "hostrix:x:987:\n"}, nil
	case c.Bin == "postconf":
		return execx.Result{Stdout: r.mailHost + "\n"}, nil
	}
	return res, err
}

type certEnv struct {
	*webT
	owners map[string]int // file -> group given by the action
}

func serverCertEnv(t *testing.T, ftp, mail bool) *certEnv {
	w := hostEnv(t, "")
	if err := os.WriteFile(filepath.Join(w.root, "etc/hostname"), []byte("server.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := &certEnv{webT: w, owners: map[string]int{}}
	w.Paths.PanelCert = filepath.Join(w.root, "tls/panel.crt")
	w.Paths.PanelKey = filepath.Join(w.root, "tls/panel.key")
	w.Paths.FTPCert = filepath.Join(w.root, "ftp/pure-ftpd.pem")
	w.Paths.MailTLSDir = filepath.Join(w.root, "mail")
	w.Run = serviceRunner{w.f, "mail.example.com"}
	w.Chown = func(p string, _, gid int) error { c.owners[filepath.Base(p)] = gid; return nil }
	files := []string{w.Paths.PanelCert, w.Paths.PanelKey}
	if ftp {
		files = append(files, w.Paths.FTPCert)
	}
	if mail {
		files = append(files, filepath.Join(w.Paths.MailTLSDir, "tls.crt"), filepath.Join(w.Paths.MailTLSDir, "tls.key"))
	}
	for _, f := range files {
		_ = os.MkdirAll(filepath.Dir(f), 0o755)
		if err := os.WriteFile(f, []byte("old "+filepath.Base(f)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func pair(t *testing.T, valid time.Duration, names ...string) proto.ServerCertArgs {
	t.Helper()
	c, k, err := certs.SelfSigned(names, nil, valid)
	if err != nil {
		t.Fatal(err)
	}
	return proto.ServerCertArgs{CertPEM: string(c), KeyPEM: string(k)}
}

func (c *certEnv) install(t *testing.T, a proto.ServerCertArgs) error {
	_, err := serverCertInstall(context.Background(), c.Env, raw(t, a))
	return err
}

func fileText(path string) string { b, _ := os.ReadFile(path); return string(b) }

func TestServerCertInstall(t *testing.T) {
	c := serverCertEnv(t, true, true)
	a := pair(t, 90*24*time.Hour, "server.example.com", "mail.example.com")
	if err := c.install(t, a); err != nil {
		t.Fatal(err)
	}
	if fileText(c.Paths.PanelCert) != a.CertPEM || fileText(c.Paths.PanelKey) != a.KeyPEM {
		t.Error("panel files not written")
	}
	if c.owners["panel.key"] != 987 {
		t.Errorf("panel key group: %v", c.owners)
	}
	if ftp := fileText(c.Paths.FTPCert); !strings.Contains(ftp, a.KeyPEM) || !strings.Contains(ftp, a.CertPEM) {
		t.Error("ftp file not written")
	}
	if fileText(filepath.Join(c.Paths.MailTLSDir, "tls.crt")) != a.CertPEM || fileText(filepath.Join(c.Paths.MailTLSDir, "tls.key")) != a.KeyPEM {
		t.Error("mail files not written")
	}
	for _, want := range []string{"nginx -t", "systemctl reload-or-restart nginx", "systemctl try-restart pure-ftpd", "systemctl try-reload-or-restart postfix", "systemctl try-reload-or-restart dovecot"} {
		if c.f.called(want) != 1 {
			t.Errorf("%q: %v", want, c.f.calls)
		}
	}
}

func TestServerCertInstallLeavesAbsentServicesAlone(t *testing.T) {
	c := serverCertEnv(t, false, false)
	if err := c.install(t, pair(t, time.Hour, "server.example.com")); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{c.Paths.FTPCert, filepath.Join(c.Paths.MailTLSDir, "tls.crt")} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s created", f)
		}
	}
	for _, call := range c.f.calls {
		if strings.Contains(call, "postfix") || strings.Contains(call, "pure-ftpd") {
			t.Errorf("touched: %s", call)
		}
	}
}

func TestServerCertWithoutTheMailNameKeepsTheMailCertificate(t *testing.T) {
	c := serverCertEnv(t, false, true)
	if err := c.install(t, pair(t, time.Hour, "server.example.com")); err != nil {
		t.Fatal(err)
	}
	if fileText(filepath.Join(c.Paths.MailTLSDir, "tls.crt")) != "old tls.crt" || c.f.called("systemctl try-reload-or-restart postfix") != 0 {
		t.Error("mail changed although the certificate does not name it")
	}
}

func TestServerCertRefusals(t *testing.T) {
	c := serverCertEnv(t, true, true)
	good := pair(t, time.Hour, "server.example.com")
	other := pair(t, time.Hour, "server.example.com")
	for name, a := range map[string]proto.ServerCertArgs{
		"another name": pair(t, time.Hour, "other.example.com"),
		"expired":      pair(t, -time.Minute, "server.example.com"),
		"wrong key":    {CertPEM: good.CertPEM, KeyPEM: other.KeyPEM},
		"garbage":      {CertPEM: "x", KeyPEM: "y"},
		"too large":    {CertPEM: good.CertPEM + strings.Repeat("\n", 70<<10), KeyPEM: good.KeyPEM},
	} {
		if c.install(t, a) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if fileText(c.Paths.PanelCert) != "old panel.crt" || len(c.f.calls) != 0 {
		t.Errorf("something changed: %v", c.f.calls)
	}
}

func TestServerCertRollsBack(t *testing.T) {
	for _, failing := range []string{"nginx -t", "systemctl try-reload-or-restart dovecot"} {
		c := serverCertEnv(t, true, true)
		c.f.failOn = failing
		if c.install(t, pair(t, time.Hour, "server.example.com", "mail.example.com")) == nil {
			t.Fatalf("%s: failure not reported", failing)
		}
		for f, old := range map[string]string{c.Paths.PanelCert: "old panel.crt", c.Paths.PanelKey: "old panel.key", c.Paths.FTPCert: "old pure-ftpd.pem", filepath.Join(c.Paths.MailTLSDir, "tls.key"): "old tls.key"} {
			if fileText(f) != old {
				t.Errorf("%s: %s not restored", failing, filepath.Base(f))
			}
		}
		if c.owners["panel.key"] != 987 {
			t.Errorf("%s: restored key lost its group: %v", failing, c.owners)
		}
		if c.f.called("systemctl reload-or-restart nginx")+c.f.called("nginx -t") < 2 {
			t.Errorf("%s: services not reloaded after restoring: %v", failing, c.f.calls)
		}
	}
}

func TestServerCertInfo(t *testing.T) {
	for _, mail := range []bool{true, false} {
		c := serverCertEnv(t, false, mail)
		out, err := serverCertInfo(context.Background(), c.Env, nil)
		want := ""
		if mail {
			want = "mail.example.com"
		}
		if err != nil || out.(proto.ServerCertInfo).MailHost != want {
			t.Errorf("mail=%v: %v %v", mail, out, err)
		}
	}
}
