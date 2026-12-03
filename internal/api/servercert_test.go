package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/certs"
	"github.com/hostrix/hostrix/internal/proto"
)

const certPath = "/api/v1/server/certificate"

func writePair(t *testing.T, crt, key string, valid time.Duration, names ...string) {
	t.Helper()
	c, k, err := certs.SelfSigned(names, nil, valid)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.WriteFile(crt, c, 0o600), os.WriteFile(key, k, 0o600)); err != nil {
		t.Fatal(err)
	}
}

// certFix is a panel on server.example.com whose current certificate is self-signed.
func certFix(t *testing.T) *webFix {
	w := newWebFix(t)
	dir := t.TempDir()
	w.s.Cfg.API.TLSCert, w.s.Cfg.API.TLSKey = filepath.Join(dir, "panel.crt"), filepath.Join(dir, "panel.key")
	writePair(t, w.s.Cfg.API.TLSCert, w.s.Cfg.API.TLSKey, 800*24*time.Hour, "ubuntu", "localhost")
	w.agent.hostname, w.agent.panelCert = "server.example.com", w.s.Cfg.API.TLSCert
	return w
}

func (w *webFix) issueCert(body map[string]string, s *sess) resp {
	return w.req(w.admin, "POST", certPath, body, s, nil)
}

func TestServerCertificateIsForSignedInAdministratorsOnly(t *testing.T) {
	w := certFix(t)
	refused := func(who string, s *sess, hdr map[string]string) {
		t.Helper()
		for _, m := range []string{"GET", "POST"} {
			if r := w.req(w.admin, m, certPath, map[string]string{}, s, hdr); r.Code != 401 && r.Code != 403 {
				t.Errorf("%s %s: %d %s", who, m, r.Code, r.Body.String())
			}
		}
	}
	refused("customer", w.sc, nil)
	w.mkUser("rita", "reseller", nil, nil, false)
	refused("reseller", w.login(w.admin, "rita", "passw0rd-rita"), nil)
	tok := w.req(w.admin, "POST", "/api/v1/auth/tokens", map[string]any{"name": "ci", "scopes": []string{"read", "write"}}, w.sa, nil)
	raw, _ := tok.json()["token"].(string)
	refused("API token", nil, map[string]string{"Authorization": "Bearer " + raw})
	if _, err := w.st.DB.Exec(`UPDATE sessions SET impersonator_id=? WHERE user_id=?`, w.alice.ID, w.boss.ID); err != nil {
		t.Fatal(err)
	}
	refused("impersonated session", w.sa, nil)
	if len(w.iss.calls) != 0 || w.agent.count("server.cert") != 0 {
		t.Errorf("a refused request had an effect: %v %v", w.iss.calls, w.agent.calls)
	}
}

func TestServerCertificateIssue(t *testing.T) {
	w := certFix(t)
	w.agent.mailHost = "mail.example.com"
	r := w.req(w.admin, "GET", certPath, nil, w.sa, nil)
	c, _ := r.json()["certificate"].(map[string]any)
	if r.Code != 200 || r.json()["hostname"] != "server.example.com" || r.json()["mail_host"] != "mail.example.com" || c["self_signed"] != true || r.json()["auto_renew"] != false {
		t.Fatalf("get: %d %s", r.Code, r.Body.String())
	}
	r = w.issueCert(map[string]string{"email": "me@example.com"}, w.sa)
	if r.Code != 200 || r.json()["auto_renew"] != true || r.json()["email"] != "me@example.com" {
		t.Fatalf("issue: %d %s", r.Code, r.Body.String())
	}
	if fmt.Sprint(w.iss.calls) != "[[server.example.com mail.example.com]]" || w.agent.count(proto.ActServerCertInstall) != 1 {
		t.Errorf("issued: %v, calls: %d", w.iss.calls, w.agent.count(proto.ActServerCertInstall))
	}
	if names := fmt.Sprint(r.json()["certificate"].(map[string]any)["names"]); names != "[server.example.com mail.example.com]" {
		t.Errorf("shown certificate: %s", names)
	}
	if strings.Contains(r.Body.String(), "PRIVATE KEY") {
		t.Error("the key left the server")
	}
	if n, text := w.auditRows(t, "server.certificate"); n != 1 || !strings.Contains(text, "success") || strings.Contains(text, "PRIVATE") {
		t.Errorf("audit: %d %s", n, text)
	}
}

func TestServerCertificateNeedsAFullHostName(t *testing.T) {
	w := certFix(t)
	w.agent.hostname = "ubuntu"
	if r := w.issueCert(map[string]string{}, w.sa); r.Code != 422 || len(w.iss.calls) != 0 {
		t.Errorf("short name: %d %s", r.Code, r.Body.String())
	}
	w.agent.hostname = "server.example.com"
	if r := w.issueCert(map[string]string{"email": "nonsense"}, w.sa); r.Code != 422 || len(w.iss.calls) != 0 {
		t.Errorf("bad e-mail: %d %s", r.Code, r.Body.String())
	}
}

func TestServerCertificateFailureChangesNothing(t *testing.T) {
	w := certFix(t)
	w.iss.err = errors.New("validation of server.example.com failed")
	r := w.issueCert(map[string]string{}, w.sa)
	if r.Code != 502 || !strings.Contains(r.Body.String(), "validation of server.example.com failed") {
		t.Fatalf("issue: %d %s", r.Code, r.Body.String())
	}
	g := w.req(w.admin, "GET", certPath, nil, w.sa, nil)
	if w.agent.count(proto.ActServerCertInstall) != 0 || g.json()["auto_renew"] != false || !strings.Contains(g.json()["error"].(string), "validation") {
		t.Errorf("after failure: %s", g.Body.String())
	}
	w.iss.err = nil
	w.agent.failOn = proto.ActServerCertInstall
	if r := w.issueCert(map[string]string{}, w.sa); r.Code != 502 || w.setting("server.cert.auto") == "1" {
		t.Errorf("install failure: %d %s", r.Code, r.Body.String())
	}
}

func TestServerCertificateRenewal(t *testing.T) {
	w := certFix(t)
	ctx := context.Background()
	writePair(t, w.s.Cfg.API.TLSCert, w.s.Cfg.API.TLSKey, 24*time.Hour, "server.example.com")
	w.s.RenewDue(ctx)
	if len(w.iss.calls) != 0 {
		t.Fatalf("renewed a certificate nobody asked the panel to look after: %v", w.iss.calls)
	}
	if r := w.issueCert(map[string]string{}, w.sa); r.Code != 200 {
		t.Fatalf("issue: %d %s", r.Code, r.Body.String())
	}
	w.s.RenewDue(ctx) // 90 days left
	if len(w.iss.calls) != 1 {
		t.Fatalf("renewed too early: %v", w.iss.calls)
	}
	// a mail server installed later is added
	w.agent.mailHost = "mail.example.com"
	w.s.RenewDue(ctx)
	if len(w.iss.calls) != 2 || fmt.Sprint(w.iss.calls[1]) != "[server.example.com mail.example.com]" {
		t.Fatalf("mail not added: %v", w.iss.calls)
	}
	// close to expiry
	writePair(t, w.s.Cfg.API.TLSCert, w.s.Cfg.API.TLSKey, 20*24*time.Hour, "server.example.com", "mail.example.com")
	w.s.RenewDue(ctx)
	if len(w.iss.calls) != 3 {
		t.Fatalf("not renewed: %v", w.iss.calls)
	}
	writePair(t, w.s.Cfg.API.TLSCert, w.s.Cfg.API.TLSKey, 20*24*time.Hour, "server.example.com", "mail.example.com")
	w.iss.err = errors.New("rate limited")
	w.s.RenewDue(ctx)
	if !strings.Contains(w.setting("server.cert.error"), "rate limited") || w.setting("server.cert.auto") != "1" {
		t.Errorf("failed renewal not recorded: %q", w.setting("server.cert.error"))
	}
}

func TestPanelPicksUpANewCertificate(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "panel.crt"), filepath.Join(dir, "panel.key")
	writePair(t, crt, key, time.Hour, "old.example.com")
	get, err := certReloader(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	name := func() string {
		c, err := get(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatal(err)
		}
		return c.Leaf.DNSNames[0]
	}
	later := func(f string, d time.Duration) { _ = os.Chtimes(f, time.Now().Add(d), time.Now().Add(d)) }
	if name() != "old.example.com" {
		t.Fatal("first load")
	}
	// only the certificate has arrived: the pair does not match, the old one keeps working
	c, _, _ := certs.SelfSigned([]string{"new.example.com"}, nil, time.Hour)
	_ = os.WriteFile(crt, c, 0o600)
	later(crt, time.Minute)
	if name() != "old.example.com" {
		t.Error("half-written pair used")
	}
	writePair(t, crt, key, time.Hour, "new.example.com")
	later(crt, 2*time.Minute)
	later(key, 2*time.Minute)
	if name() != "new.example.com" {
		t.Error("new certificate not picked up")
	}
	_ = os.Remove(key)
	if name() != "new.example.com" {
		t.Error("missing file must not break the panel")
	}
	if _, err := certReloader(crt, key); err == nil {
		t.Error("starting without a key must fail")
	}
}
