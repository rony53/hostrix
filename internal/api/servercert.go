package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/certs"
	"github.com/hostrix/hostrix/internal/dnsspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

const (
	settingCertAuto  = "server.cert.auto"  // "1" once the panel obtained the certificate: it then renews it
	settingCertError = "server.cert.error" // why the last attempt failed

	renewServerCertBefore = 30 * 24 * time.Hour
)

var errCertBusy = errors.New("a certificate request is already running")

// panelLeaf reads the certificate the panel serves.
func (s *Server) panelLeaf() (*x509.Certificate, error) {
	b, err := os.ReadFile(s.Cfg.API.TLSCert)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no certificate in " + s.Cfg.API.TLSCert)
	}
	return x509.ParseCertificate(blk.Bytes)
}

// serverCertNames is what the server's certificate should name: the host name and, with a mail
// server, the name that calls itself.
func (s *Server) serverCertNames(ctx context.Context, p *principal) (host, mail string, err error) {
	var h proto.Hostname
	if err = s.Agent.Call(ctx, proto.ActHostnameGet, p.actor(), struct{}{}, &h); err != nil {
		return "", "", err
	}
	var m proto.ServerCertInfo
	if err = s.Agent.Call(ctx, proto.ActServerCertInfo, p.actor(), struct{}{}, &m); err != nil {
		return "", "", err
	}
	return h.Name, m.MailHost, nil
}

// obtainServerCert gets a Let's Encrypt certificate and has the agent install it.
func (s *Server) obtainServerCert(ctx context.Context, p *principal, host, mail string) error {
	if s.Issuer == nil {
		return errors.New("ACME is not available on this server")
	}
	if !s.certMu.TryLock() {
		return errCertBusy
	}
	defer s.certMu.Unlock()
	names := []string{host}
	if mail != "" && !strings.EqualFold(mail, host) {
		names = append(names, mail)
	}
	res, err := s.Issuer.Issue(ctx, s.acmeConfig(ctx), names)
	if err == nil {
		if _, err = certs.Inspect(res.CertPEM, res.KeyPEM); err == nil {
			err = s.Agent.Call(ctx, proto.ActServerCertInstall, p.actor(), proto.ServerCertArgs{CertPEM: res.CertPEM, KeyPEM: res.KeyPEM}, nil)
		}
	}
	// recorded even when the administrator's browser has given up waiting
	save := context.WithoutCancel(ctx)
	if err != nil {
		_ = s.Store.SetSetting(save, settingCertError, err.Error())
		return err
	}
	return errors.Join(s.Store.SetSetting(save, settingCertError, ""), s.Store.SetSetting(save, settingCertAuto, "1"))
}

// publicName reports whether a certificate authority can be asked about the host name.
func publicName(host string) error {
	if n, err := dnsspec.ServerName(host); err != nil || !strings.EqualFold(n, host) {
		return fmt.Errorf("%w: first set a full server host name, such as server.example.com", validate.ErrInvalid)
	}
	return nil
}

// renewServerCert renews the server's certificate when it is about to expire or no longer names
// the server and its mail server.
func (s *Server) renewServerCert(ctx context.Context, p *principal) {
	if s.Store.GetSetting(ctx, settingCertAuto, "") != "1" {
		return
	}
	host, mail, err := s.serverCertNames(ctx, p)
	if err != nil || publicName(host) != nil {
		s.Log.Warn("server certificate not checked", "host", host, "err", err)
		return
	}
	if c, err := s.panelLeaf(); err == nil && time.Until(c.NotAfter) > renewServerCertBefore &&
		c.VerifyHostname(host) == nil && (mail == "" || c.VerifyHostname(mail) == nil) {
		return
	}
	if err := s.obtainServerCert(ctx, p, host, mail); err != nil {
		s.Log.Warn("server certificate renewal failed", "host", host, "err", err)
		return
	}
	s.Log.Info("server certificate renewed", "host", host)
}

func (rt *router) writeServerCert(w http.ResponseWriter, r *http.Request, host, mail string) {
	s, ctx := rt.s, r.Context()
	var view map[string]any
	if c, err := s.panelLeaf(); err == nil {
		issuer := c.Issuer.CommonName
		if len(c.Issuer.Organization) > 0 {
			issuer = strings.TrimSpace(c.Issuer.Organization[0] + " " + issuer)
		}
		view = map[string]any{"names": c.DNSNames, "issuer": issuer, "not_after": c.NotAfter.UTC().Format(time.RFC3339),
			"self_signed":  bytes.Equal(c.RawIssuer, c.RawSubject),
			"covers_names": c.VerifyHostname(host) == nil && (mail == "" || c.VerifyHostname(mail) == nil)}
	}
	writeJSON(w, 200, map[string]any{"hostname": host, "mail_host": mail, "certificate": view, "email": s.acmeConfig(ctx).Email,
		"auto_renew": s.Store.GetSetting(ctx, settingCertAuto, "") == "1", "error": s.Store.GetSetting(ctx, settingCertError, "")})
}

func (rt *router) serverCertGet(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.serverAdmin(w, r, p) {
		return
	}
	host, mail, err := rt.s.serverCertNames(r.Context(), p)
	if err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	rt.writeServerCert(w, r, host, mail)
}

func (rt *router) serverCertIssue(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.serverAdmin(w, r, p) {
		return
	}
	s, ctx := rt.s, r.Context()
	var req struct {
		Email string `json:"email"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	email := strings.TrimSpace(req.Email)
	if email != "" {
		if err := validate.Email(email); err != nil {
			s.fail(w, r, err, false)
			return
		}
	}
	host, mail, err := s.serverCertNames(ctx, p)
	if err != nil {
		s.fail(w, r, err, true)
		return
	}
	if err := publicName(host); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if email != "" {
		if err := s.Store.SetSetting(ctx, "acme.email", email); err != nil {
			s.fail(w, r, err, false)
			return
		}
	}
	// the certificate authority is given two minutes, the installation a little more
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(180 * time.Second))
	if err := s.obtainServerCert(ctx, p, host, mail); err != nil {
		if errors.Is(err, errCertBusy) {
			writeProblem(w, 409, "conflict", "Conflict", err.Error(), nil)
			return
		}
		s.auditLog(r, p, "server.certificate", "server", host, "error", map[string]any{"error": err.Error()})
		writeProblem(w, 502, "acme_failed", "Certificate request failed", err.Error(), nil)
		return
	}
	s.auditLog(r, p, "server.certificate", "server", host, "success", nil)
	rt.writeServerCert(w, r, host, mail)
}
