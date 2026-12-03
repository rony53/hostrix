// Package mailspec holds the e-mail input grammar and DKIM keys shared by the API and the agent.
package mailspec

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"regexp"
	"strings"

	"github.com/hostrix/hostrix/internal/validate"
)

// Selector is the DKIM selector Hostrix publishes keys under.
const Selector = "hostrix"

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", validate.ErrInvalid, fmt.Sprintf(format, a...))
}

var reLocal = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9_-])?$`)

// LocalPart validates the part before "@". It becomes a directory name and a lookup key, so the
// grammar is much narrower than what the mail standards allow ("+" is left for sub-addressing).
func LocalPart(s string) error {
	if !reLocal.MatchString(s) || strings.Contains(s, "..") {
		return bad("mailbox names are 1-64 lowercase letters, digits, dots, dashes or underscores")
	}
	return nil
}

// GenerateDKIM returns a new 2048-bit RSA signing key as PEM.
func GenerateDKIM() ([]byte, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// DKIMRecord returns the TXT record content that publishes the public half of a signing key.
func DKIMRecord(keyPEM []byte) (string, error) {
	blk, _ := pem.Decode(keyPEM)
	if blk == nil {
		return "", bad("DKIM key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return "", bad("DKIM key cannot be read")
	}
	k, ok := parsed.(*rsa.PrivateKey)
	if !ok || k.N.BitLen() < 2048 {
		return "", bad("DKIM key must be RSA with at least 2048 bits")
	}
	pub, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return "", err
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub), nil
}
