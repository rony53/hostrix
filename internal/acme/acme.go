// Package acme obtains certificates over ACME (RFC 8555) with the HTTP-01 challenge, using
// golang.org/x/crypto/acme. Challenge tokens are written to a webroot that every vhost serves
// under /.well-known/acme-challenge/. DNS-01 (wildcards) arrives with the DNS module.
package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	xacme "golang.org/x/crypto/acme"

	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

const DefaultDirectory = "https://acme-v02.api.letsencrypt.org/directory"

type Config struct {
	DirectoryURL string
	Email        string
	CAFile       string // optional PEM bundle for private ACME servers (tests, enterprise CAs)
	Webroot      string
	DNS          DNSProvider // optional: enables DNS-01 (required for wildcard names)
	PreferDNS    bool        // use DNS-01 even for non-wildcard names
}

type Result struct {
	CertPEM, KeyPEM     string
	NotBefore, NotAfter time.Time
}

type Issuer struct {
	Store *store.Store
	Key   crypto.Key
}

func (i *Issuer) httpClient(cfg Config) (*http.Client, error) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if cfg.CAFile != "" {
		pemBytes, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("acme.ca_file contains no PEM certificate")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}, nil
}

// account loads or creates (and registers) the ACME account for this directory + e-mail.
func (i *Issuer) account(ctx context.Context, cfg Config) (*xacme.Client, error) {
	hc, err := i.httpClient(cfg)
	if err != nil {
		return nil, err
	}
	aad := []byte("acme_accounts:" + cfg.DirectoryURL + "|" + cfg.Email)
	var key *ecdsa.PrivateKey
	acc, err := i.Store.GetACMEAccount(ctx, cfg.DirectoryURL, cfg.Email)
	switch {
	case err == nil:
		der, err := i.Key.Open(acc.KeyEnc, aad)
		if err != nil {
			return nil, fmt.Errorf("cannot decrypt ACME account key: %w", err)
		}
		if key, err = x509.ParseECPrivateKey(der); err != nil {
			return nil, err
		}
		return &xacme.Client{Key: key, DirectoryURL: cfg.DirectoryURL, HTTPClient: hc, UserAgent: "hostrix"}, nil
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, err
	}
	cl := &xacme.Client{Key: key, DirectoryURL: cfg.DirectoryURL, HTTPClient: hc, UserAgent: "hostrix"}
	if _, err := cl.Register(ctx, &xacme.Account{Contact: []string{"mailto:" + cfg.Email}}, xacme.AcceptTOS); err != nil && !errors.Is(err, xacme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("ACME account registration failed: %w", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	enc, err := i.Key.Seal(der, aad)
	if err != nil {
		return nil, err
	}
	if err := i.Store.CreateACMEAccount(ctx, store.ACMEAccount{DirectoryURL: cfg.DirectoryURL, Email: cfg.Email, KeyEnc: enc, Registration: "{}"}); err != nil {
		return nil, err
	}
	return cl, nil
}

// Issue requests a certificate for names (HTTP-01; no wildcards).
func (i *Issuer) Issue(ctx context.Context, cfg Config, names []string) (*Result, error) {
	if len(names) == 0 || len(names) > 100 {
		return nil, fmt.Errorf("%w: 1-100 names required", validate.ErrInvalid)
	}
	for _, n := range names {
		base := n
		if strings.HasPrefix(n, "*.") {
			if cfg.DNS == nil {
				return nil, fmt.Errorf("%w: wildcard certificates need DNS-01, which requires the domain's DNS to be hosted on this server", validate.ErrInvalid)
			}
			base = strings.TrimPrefix(n, "*.")
		}
		if _, err := validate.Domain(base); err != nil {
			return nil, err
		}
	}
	if cfg.Email == "" || cfg.Webroot == "" {
		return nil, errors.New("ACME is not configured (set acme.email in server settings)")
	}
	if cfg.DirectoryURL == "" {
		cfg.DirectoryURL = DefaultDirectory
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	cl, err := i.account(ctx, cfg)
	if err != nil {
		return nil, err
	}
	order, err := cl.AuthorizeOrder(ctx, xacme.DomainIDs(names...))
	if err != nil {
		return nil, fmt.Errorf("ACME order failed: %w", err)
	}
	var cleanups []func()
	defer func() {
		for _, f := range cleanups {
			f()
		}
	}()
	for _, authzURL := range order.AuthzURLs {
		authz, err := cl.GetAuthorization(ctx, authzURL)
		if err != nil {
			return nil, fmt.Errorf("ACME authorization lookup failed: %w", err)
		}
		if authz.Status == xacme.StatusValid {
			continue
		}
		// wildcard names can only be proven with DNS-01; everything else uses HTTP-01 unless DNS is preferred
		useDNS := authz.Wildcard || (cfg.PreferDNS && cfg.DNS != nil)
		kind := "http-01"
		if useDNS {
			kind = "dns-01"
		}
		var chal *xacme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == kind {
				chal = c
			}
		}
		if chal == nil {
			return nil, fmt.Errorf("ACME server offered no %s challenge for %s", kind, authz.Identifier.Value)
		}
		// Tokens are base64url, but never trust a server-supplied path or DNS component.
		if strings.ContainsAny(chal.Token, `/\.`) || chal.Token == "" {
			return nil, errors.New("ACME server returned an unsafe challenge token")
		}
		var cleanup func()
		if useDNS {
			if cfg.DNS == nil {
				return nil, fmt.Errorf("%w: %s needs DNS-01, but this server's DNS is not available", validate.ErrInvalid, authz.Identifier.Value)
			}
			cleanup, err = presentDNS(ctx, cl, cfg.DNS, authz.Identifier.Value, chal)
		} else {
			cleanup, err = presentHTTP(cl, cfg.Webroot, chal)
		}
		if cleanup != nil {
			cleanups = append(cleanups, cleanup)
		}
		if err != nil {
			return nil, err
		}
		if _, err := cl.Accept(ctx, chal); err != nil {
			return nil, fmt.Errorf("ACME challenge accept failed: %w", err)
		}
		if _, err := cl.WaitAuthorization(ctx, authzURL); err != nil {
			what := "does its DNS point to this server and is port 80 reachable?"
			if useDNS {
				what = "is this server authoritative for the domain's DNS (delegation at the registrar)?"
			}
			return nil, fmt.Errorf("validation of %s failed (%s): %w", authz.Identifier.Value, what, err)
		}
	}
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names}, certKey)
	if err != nil {
		return nil, err
	}
	ready, err := cl.WaitOrder(ctx, order.URI) // returns once the order is ready to be finalised
	if err != nil {
		return nil, fmt.Errorf("ACME order not ready: %w", err)
	}
	if ready.FinalizeURL != "" {
		order.FinalizeURL = ready.FinalizeURL
	}
	// CreateCertFromOrder carries the order URL, so polling works even when the CA's finalize
	// response has no Location header (Pebble, some others).
	der, _, err := cl.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return nil, fmt.Errorf("ACME finalize failed: %w", err)
	}
	var chain strings.Builder
	for _, d := range der {
		chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d}))
	}
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalECPrivateKey(certKey)
	if err != nil {
		return nil, err
	}
	return &Result{CertPEM: chain.String(), KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})),
		NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}, nil
}

// DNSProvider publishes DNS-01 challenge records (implemented by the panel through the agent).
type DNSProvider interface {
	Present(ctx context.Context, domain, value string) error
	Cleanup(ctx context.Context, domain, value string) error
}

func presentDNS(ctx context.Context, cl *xacme.Client, dns DNSProvider, domain string, chal *xacme.Challenge) (func(), error) {
	value, err := cl.DNS01ChallengeRecord(chal.Token)
	if err != nil {
		return nil, err
	}
	if err := dns.Present(ctx, domain, value); err != nil {
		return nil, fmt.Errorf("could not publish the DNS challenge for %s: %w", domain, err)
	}
	return func() { _ = dns.Cleanup(context.Background(), domain, value) }, nil
}

func presentHTTP(cl *xacme.Client, webroot string, chal *xacme.Challenge) (func(), error) {
	body, err := cl.HTTP01ChallengeResponse(chal.Token)
	if err != nil {
		return nil, err
	}
	// The API runs with UMask=0077; nginx (another user) must be able to read the challenge,
	// so modes are set explicitly rather than inherited from the umask.
	dir := filepath.Join(webroot, ".well-known", "acme-challenge")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	for _, d := range []string{filepath.Join(webroot, ".well-known"), dir} {
		if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // G302: the web server must be able to read the challenge directory
			return nil, err
		}
	}
	f := filepath.Join(dir, chal.Token)
	if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
		return nil, err
	}
	if err := os.Chmod(f, 0o644); err != nil {
		return nil, err
	}
	return func() { _ = os.Remove(f) }, nil
}
