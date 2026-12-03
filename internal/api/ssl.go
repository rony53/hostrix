package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/acme"
	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/certs"
	"github.com/hostrix/hostrix/internal/dnsspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

// CertIssuer obtains certificates over ACME (satisfied by *acme.Issuer; faked in tests).
type CertIssuer interface {
	Issue(ctx context.Context, cfg acme.Config, names []string) (*acme.Result, error)
}

func certAAD(domainID int64) []byte { return []byte(fmt.Sprintf("certificates:%d", domainID)) }

// certNames lists the names a certificate for d should cover (www and aliases included).
func (s *Server) certNames(ctx context.Context, d *store.Domain) []string {
	names := []string{d.Name}
	withWWW := d.Type == "primary" || d.Type == "addon"
	if withWWW {
		names = append(names, "www."+d.Name)
	}
	if kids, err := s.Store.ListChildren(ctx, d.ID, "alias"); err == nil {
		for _, k := range kids {
			names = append(names, k.Name)
			if withWWW {
				names = append(names, "www."+k.Name)
			}
		}
	}
	return names
}

// installCert stores a certificate (key encrypted), installs it through the agent and re-applies the vhost.
func (s *Server) installCert(ctx context.Context, p *principal, d *store.Domain, o *store.User, typ, challenge string, autoRenew bool, certPEM, keyPEM string) error {
	info, err := certs.Inspect(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("%w: %v", validate.ErrInvalid, err)
	}
	if err := s.Agent.Call(ctx, proto.ActCertInstall, p.actor(), proto.CertInstallArgs{Owner: owner(o), Name: d.Name, CertPEM: certPEM, KeyPEM: keyPEM}, nil); err != nil {
		return err
	}
	enc, err := s.Key.Seal([]byte(keyPEM), certAAD(d.ID))
	if err != nil {
		return err
	}
	sans, _ := json.Marshal(info.SANs)
	wildcard := false
	for _, n := range info.SANs {
		wildcard = wildcard || strings.HasPrefix(n, "*.")
	}
	c := store.Certificate{DomainID: d.ID, Type: typ, SANs: string(sans), CertPEM: certPEM, KeyEnc: enc,
		NotBefore: store.Format(info.NotBefore), NotAfter: store.Format(info.NotAfter), AutoRenew: autoRenew, Wildcard: wildcard}
	if wildcard && challenge == "http-01" {
		challenge = "dns-01"
	}
	if challenge != "" {
		c.Challenge = &challenge
	}
	if err := s.Store.ReplaceCertificate(ctx, c); err != nil {
		return err
	}
	return s.syncDomain(ctx, p, d, o, specOpts{})
}

func (s *Server) installSelfSigned(ctx context.Context, p *principal, d *store.Domain, o *store.User) error {
	crt, key, err := certs.SelfSigned(s.certNames(ctx, d), nil, 365*24*time.Hour)
	if err != nil {
		return err
	}
	return s.installCert(ctx, p, d, o, "selfsigned", "", false, string(crt), string(key))
}

func (s *Server) acmeConfig(ctx context.Context) acme.Config {
	cfg := acme.Config{
		DirectoryURL: s.Store.GetSetting(ctx, "acme.directory_url", acme.DefaultDirectory),
		Email:        s.Store.GetSetting(ctx, "acme.email", ""),
		CAFile:       s.Store.GetSetting(ctx, "acme.ca_file", ""),
		Webroot:      filepath.Join(s.Cfg.Paths.DataDir, "acme-webroot"),
	}
	if cfg.Email == "" { // fall back to the first administrator's address
		_ = s.Store.DB.QueryRowContext(ctx, `SELECT email FROM users WHERE role='admin' AND status='active' ORDER BY id LIMIT 1`).Scan(&cfg.Email)
	}
	return cfg
}

// agentDNS publishes DNS-01 challenge records in the owner's zones through the agent.
type agentDNS struct {
	s *Server
	p *principal
	o *store.User
}

// zoneFor finds the owner's zone that contains name (longest suffix match).
func (a *agentDNS) zoneFor(ctx context.Context, name string) (*store.DNSZone, error) {
	zs, err := a.s.Store.ListZones(ctx, a.o.ID)
	if err != nil {
		return nil, err
	}
	var best *store.DNSZone
	for _, z := range zs {
		if (name == z.Name || strings.HasSuffix(name, "."+z.Name)) && (best == nil || len(z.Name) > len(best.Name)) {
			best = z
		}
	}
	if best == nil {
		return nil, fmt.Errorf("%s has no DNS zone on this server", name)
	}
	return best, nil
}

func (a *agentDNS) call(ctx context.Context, domain, value, op string) error {
	z, err := a.zoneFor(ctx, domain)
	if err != nil {
		return err
	}
	host := "_acme-challenge"
	if rel := strings.TrimSuffix(domain, "."+z.Name); domain != z.Name && rel != "" {
		host += "." + rel
	}
	return a.s.Agent.Call(ctx, proto.ActDNSACME, a.p.actor(), proto.DNSACMEArgs{Owner: owner(a.o), Zone: z.Name, Host: host, Value: value, Op: op}, nil)
}

func (a *agentDNS) Present(ctx context.Context, domain, value string) error {
	return a.call(ctx, domain, value, "present")
}

func (a *agentDNS) Cleanup(ctx context.Context, domain, value string) error {
	return a.call(ctx, domain, value, "cleanup")
}

// issueLE obtains and installs a Let's Encrypt certificate for d.
func (s *Server) issueLE(ctx context.Context, p *principal, d *store.Domain, o *store.User, names []string) error {
	if s.Issuer == nil {
		return fmt.Errorf("ACME is not available on this server")
	}
	cfg := s.acmeConfig(ctx)
	if validate.Email(o.Email) == nil { // the account owner's address; otherwise the server-wide one
		cfg.Email = o.Email
	}
	if s.dnsEnabled(ctx) {
		cfg.DNS = &agentDNS{s: s, p: p, o: o}
	}
	res, err := s.Issuer.Issue(ctx, cfg, names)
	if err != nil {
		return err
	}
	return s.installCert(ctx, p, d, o, "letsencrypt", "http-01", true, res.CertPEM, res.KeyPEM)
}

func (rt *router) certGet(w http.ResponseWriter, r *http.Request, p *principal) {
	d, _ := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	v := rt.s.viewOf(r.Context(), d)
	writeJSON(w, 200, map[string]any{"certificate": v.Certificate, "force_https": d.ForceHTTPS})
}

func (rt *router) certIssue(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	if d.Status != "active" {
		writeProblem(w, 409, "conflict", "Conflict", "the domain must be active (website configured) before a certificate can be requested", nil)
		return
	}
	var req struct {
		Wildcard bool `json:"wildcard"`
	}
	if r.ContentLength != 0 {
		if err := readJSON(r, &req); err != nil {
			s.fail(w, r, err, false)
			return
		}
	}
	names := s.certNames(r.Context(), d)
	if req.Wildcard {
		if d.Type != "primary" && d.Type != "addon" {
			s.fail(w, r, fmt.Errorf("%w: wildcard certificates are available for primary and addon domains", validate.ErrInvalid), false)
			return
		}
		if !s.dnsEnabled(r.Context()) {
			s.fail(w, r, fmt.Errorf("%w: wildcard certificates need this server to host the domain's DNS", validate.ErrInvalid), false)
			return
		}
		names = []string{d.Name, "*." + d.Name} // the wildcard also covers www and every subdomain
	}
	if err := s.issueLE(r.Context(), p, d, o, names); err != nil {
		s.auditLog(r, p, "cert.issue", "domain", d.Name, "error", map[string]any{"error": err.Error()})
		if c, cerr := s.Store.GetCertificate(r.Context(), d.ID); cerr == nil {
			s.Store.SetCertificateError(r.Context(), c.ID, err.Error())
		}
		status := http.StatusBadGateway
		writeProblem(w, status, "acme_failed", "Certificate request failed", err.Error(), nil)
		return
	}
	s.auditLog(r, p, "cert.issue", "domain", d.Name, "success", nil)
	d, _ = s.Store.GetDomain(r.Context(), d.ID)
	writeJSON(w, 200, map[string]any{"domain": s.viewOf(r.Context(), d)})
}

func (rt *router) certUpload(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	var req struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if !strings.Contains(req.CertPEM, "BEGIN CERTIFICATE") || !strings.Contains(req.KeyPEM, "PRIVATE KEY") {
		s.fail(w, r, fmt.Errorf("%w: provide PEM-encoded certificate chain and private key", validate.ErrInvalid), false)
		return
	}
	if err := s.installCert(r.Context(), p, d, o, "custom", "", false, req.CertPEM, req.KeyPEM); err != nil {
		s.auditLog(r, p, "cert.upload", "domain", d.Name, "error", map[string]any{"error": err.Error()})
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "cert.upload", "domain", d.Name, "success", nil)
	d, _ = s.Store.GetDomain(r.Context(), d.ID)
	writeJSON(w, 200, map[string]any{"domain": s.viewOf(r.Context(), d)})
}

func (rt *router) certSelfSigned(w http.ResponseWriter, r *http.Request, p *principal) {
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	if err := rt.s.installSelfSigned(r.Context(), p, d, o); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	d, _ = rt.s.Store.GetDomain(r.Context(), d.ID)
	writeJSON(w, 200, map[string]any{"domain": rt.s.viewOf(r.Context(), d)})
}

func (rt *router) certPatch(w http.ResponseWriter, r *http.Request, p *principal) {
	d, _ := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	var req struct {
		AutoRenew bool `json:"auto_renew"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if _, err := rt.s.Store.DB.ExecContext(r.Context(), `UPDATE certificates SET auto_renew=? WHERE domain_id=?`, b2int(req.AutoRenew), d.ID); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	writeJSON(w, 200, map[string]bool{"auto_renew": req.AutoRenew})
}

func b2int(b bool) int {
	if b {
		return 1
	}
	return 0
}

// certDelete removes HTTPS: the vhost is re-applied without SSL first so nginx never references a missing file.
func (rt *router) certDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	d, o := rt.loadDomain(w, r, p)
	if d == nil {
		return
	}
	c, err := s.Store.GetCertificate(ctx, d.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	d.ForceHTTPS = false
	if err := s.Store.SaveDomain(ctx, d); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.Store.DeleteCertificate(ctx, d.ID); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncDomain(ctx, p, d, o, specOpts{}); err != nil {
		_ = s.Store.ReplaceCertificate(ctx, *c) // keep the working state
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	if err := s.Agent.Call(ctx, proto.ActCertRemove, p.actor(), proto.CertRemoveArgs{Owner: owner(o), Name: d.Name}, nil); err != nil {
		s.Log.Warn("cert file removal failed", "domain", d.Name, "err", err)
	}
	s.auditLog(r, p, "cert.delete", "domain", d.Name, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---- renewal ----

var systemActor = proto.Actor{UserID: 0, Username: "system", Role: "admin"}

// RenewDue renews every auto-renewing Let's Encrypt certificate expiring within 30 days.
func (s *Server) RenewDue(ctx context.Context) {
	s.renewServerCert(ctx, &principal{User: &store.User{ID: 0, Username: systemActor.Username, Role: "admin", Status: "active"}})
	cutoff := store.Format(time.Now().Add(30 * 24 * time.Hour))
	due, err := s.Store.ListRenewable(ctx, cutoff)
	if err != nil {
		s.Log.Error("renewal query failed", "err", err)
		return
	}
	for _, c := range due {
		if ctx.Err() != nil {
			return
		}
		d, err := s.Store.GetDomain(ctx, c.DomainID)
		if err != nil {
			continue
		}
		o, err := s.Store.GetUser(ctx, d.UserID)
		if err != nil || o.Status != "active" || o.UID == nil {
			continue // suspended accounts are renewed after they are reinstated
		}
		var names []string
		_ = json.Unmarshal([]byte(c.SANs), &names)
		if len(names) == 0 {
			names = s.certNames(ctx, d)
		}
		pr := &principal{User: &store.User{ID: 0, Username: systemActor.Username, Role: "admin", Status: "active"}}
		if err := s.issueLE(ctx, pr, d, o, names); err != nil {
			s.Log.Warn("certificate renewal failed", "domain", d.Name, "err", err)
			s.Store.SetCertificateError(ctx, c.ID, "renewal failed: "+err.Error())
			continue
		}
		s.Log.Info("certificate renewed", "domain", d.Name)
	}
}

// RunRenewals checks for due certificates shortly after start and then every six hours.
func (s *Server) RunRenewals(ctx context.Context) {
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.RenewDue(ctx)
			t.Reset(6 * time.Hour)
		}
	}
}

// ---- server settings (admin) ----

var settingKeys = map[string]func(string) error{
	"acme.email": func(v string) error {
		if v == "" {
			return nil
		}
		return validate.Email(v)
	},
	"acme.directory_url": func(v string) error {
		if !strings.HasPrefix(v, "https://") || len(v) > 300 || strings.ContainsAny(v, " \n\r\"'") {
			return fmt.Errorf("%w: must be an https:// URL", validate.ErrInvalid)
		}
		return nil
	},
	"dns.enabled": func(v string) error {
		if v != "0" && v != "1" {
			return fmt.Errorf("%w: must be 0 or 1", validate.ErrInvalid)
		}
		return nil
	},
	"dns.ip": func(v string) error {
		if a, err := netip.ParseAddr(v); v != "" && (err != nil || !a.Is4()) {
			return fmt.Errorf("%w: must be an IPv4 address", validate.ErrInvalid)
		}
		return nil
	},
	"dns.ip6": func(v string) error {
		if a, err := netip.ParseAddr(v); v != "" && (err != nil || !a.Is6()) {
			return fmt.Errorf("%w: must be an IPv6 address", validate.ErrInvalid)
		}
		return nil
	},
	"dns.ns1": func(v string) error { return optHost(v) },
	"dns.ns2": func(v string) error { return optHost(v) },
	"dns.hostmaster": func(v string) error {
		if v == "" {
			return nil
		}
		_, err := dnsspec.Hostmaster(v)
		return err
	},
	"acme.ca_file": func(v string) error {
		if v != "" && (!strings.HasPrefix(v, "/") || strings.Contains(v, "..") || len(v) > 300) {
			return fmt.Errorf("%w: must be an absolute path", validate.ErrInvalid)
		}
		return nil
	},
}

func (rt *router) settingsGet(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerView, nil) {
		return
	}
	cfg := rt.s.acmeConfig(r.Context())
	writeJSON(w, 200, map[string]any{"settings": map[string]string{
		"acme.email": rt.s.Store.GetSetting(r.Context(), "acme.email", ""), "acme.directory_url": cfg.DirectoryURL, "acme.ca_file": cfg.CAFile,
		"dns.enabled": rt.s.Store.GetSetting(r.Context(), "dns.enabled", "0"), "dns.ip": rt.s.Store.GetSetting(r.Context(), "dns.ip", ""), "dns.ip6": rt.s.Store.GetSetting(r.Context(), "dns.ip6", ""),
		"dns.ns1": rt.s.Store.GetSetting(r.Context(), "dns.ns1", ""), "dns.ns2": rt.s.Store.GetSetting(r.Context(), "dns.ns2", ""), "dns.hostmaster": rt.s.Store.GetSetting(r.Context(), "dns.hostmaster", "")}})
}

func (rt *router) settingsPut(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		Settings map[string]string `json:"settings"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	for k, v := range req.Settings {
		check, ok := settingKeys[k]
		if !ok {
			rt.s.fail(w, r, fmt.Errorf("%w: unknown setting %q", validate.ErrInvalid, k), false)
			return
		}
		if err := check(v); err != nil {
			rt.s.fail(w, r, err, false)
			return
		}
	}
	// the values every zone is built from: when one changes, the zones are published again
	republish := false
	for _, k := range []string{"dns.ns1", "dns.ns2", "dns.ip", "dns.ip6"} {
		v, sent := req.Settings[k]
		republish = republish || (sent && v != rt.s.Store.GetSetting(r.Context(), k, ""))
	}
	for k, v := range req.Settings {
		if err := rt.s.Store.SetSetting(r.Context(), k, v); err != nil {
			rt.s.fail(w, r, err, false)
			return
		}
	}
	if republish && rt.s.dnsEnabled(r.Context()) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(150 * time.Second))
		for _, warning := range rt.s.publishServerNames(r.Context(), p) {
			rt.s.Log.Warn("DNS settings saved", "detail", warning)
		}
	}
	rt.s.auditLog(r, p, "server.settings", "settings", "", "success", map[string]any{"keys": len(req.Settings)})
	rt.settingsGet(w, r, p)
}

func optHost(v string) error {
	if v == "" {
		return nil
	}
	_, err := dnsspec.Host(v)
	return err
}
