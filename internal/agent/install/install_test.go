package install

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSelfSignedCertIsUsable(t *testing.T) {
	c, k, err := selfSigned("panel.example.com", []net.IP{net.ParseIP("203.0.113.7")}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(c, k)
	if err != nil {
		t.Fatalf("cert/key pair invalid: %v", err)
	}
	blk, _ := pem.Decode(c)
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	_ = pair
	if err := cert.VerifyHostname("panel.example.com"); err != nil {
		t.Error(err)
	}
	if err := cert.VerifyHostname("203.0.113.7"); err != nil {
		t.Error(err)
	}
	if cert.PublicKeyAlgorithm != x509.ECDSA || cert.NotAfter.Before(time.Now()) {
		t.Error("unexpected cert properties")
	}
}

func TestPrimaryIPNeverEmpty(t *testing.T) {
	if strings.TrimSpace(primaryIP()) == "" {
		t.Error("empty")
	}
}
