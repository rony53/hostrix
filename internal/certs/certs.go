// Package certs holds X.509 helpers shared by the installer and the API.
package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

// SelfSigned builds an ECDSA P-256 certificate covering the DNS names and IPs.
func SelfSigned(names []string, ips []net.IP, valid time.Duration) (certPEM, keyPEM []byte, err error) {
	if len(names) == 0 {
		return nil, nil, errors.New("at least one name required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0], Organization: []string{"Hostrix self-signed"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(valid),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     names,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), nil
}

// Info is what the panel shows about a certificate.
type Info struct {
	NotBefore, NotAfter time.Time
	SANs                []string
	Issuer              string
}

// Inspect parses the leaf of a PEM chain and verifies that the key belongs to it.
func Inspect(certPEM, keyPEM string) (*Info, error) {
	if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
		return nil, errors.New("the private key does not match the certificate")
	}
	rest := []byte(certPEM)
	blk, _ := pem.Decode(rest)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("no certificate found")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("unparseable certificate: %w", err)
	}
	sans := append([]string{}, c.DNSNames...)
	return &Info{NotBefore: c.NotBefore, NotAfter: c.NotAfter, SANs: sans, Issuer: c.Issuer.CommonName}, nil
}
