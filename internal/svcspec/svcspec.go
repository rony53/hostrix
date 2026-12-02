// Package svcspec validates FTP and SSH inputs shared by the API and the agent.
package svcspec

import (
	"crypto/rsa"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/hostrix/hostrix/internal/validate"
)

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", validate.ErrInvalid, fmt.Sprintf(format, a...))
}

var (
	reFTPUser = regexp.MustCompile(`^[a-z][a-z0-9]{2,23}_[a-z0-9]{1,16}$`)
	reComment = regexp.MustCompile(`[^A-Za-z0-9@._ -]`)
)

// FTPUsername checks "<account>_<name>" for the given account.
func FTPUsername(account, name string) error {
	if !strings.HasPrefix(name, account+"_") || !reFTPUser.MatchString(name) {
		return bad("FTP user names look like %s_<name> (1-16 lowercase letters/digits)", account)
	}
	return nil
}

// Key is a parsed, normalised public key.
type Key struct {
	Line        string // "type base64 comment" without options
	Fingerprint string // SHA256:...
	Type        string
}

// ParseKey validates one authorized_keys style public key. Options (command=, from=, ...) are refused:
// the panel adds its own restrictions. DSA and RSA < 2048 bits are refused.
func ParseKey(line string) (*Key, error) {
	line = strings.TrimSpace(line)
	if line == "" || len(line) > 8192 || strings.ContainsAny(line, "\r\n\x00") {
		return nil, bad("provide a single-line public key")
	}
	pub, comment, opts, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, bad("not a valid SSH public key")
	}
	if len(opts) > 0 {
		return nil, bad("key options are not allowed; paste only the key")
	}
	switch pub.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
	case ssh.KeyAlgoRSA:
		if cp, ok := pub.(ssh.CryptoPublicKey); ok {
			if rk, ok := cp.CryptoPublicKey().(*rsa.PublicKey); !ok || rk.N.BitLen() < 2048 {
				return nil, bad("RSA keys must be at least 2048 bits")
			}
		}
	default:
		return nil, bad("unsupported key type %s (use ed25519, ecdsa or rsa >= 2048)", pub.Type())
	}
	comment = reComment.ReplaceAllString(comment, "_")
	if len(comment) > 60 {
		comment = comment[:60]
	}
	b64 := strings.TrimSpace(strings.SplitN(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), " ", 2)[1])
	l := pub.Type() + " " + b64
	if comment != "" {
		l += " " + comment
	}
	return &Key{Line: l, Fingerprint: ssh.FingerprintSHA256(pub), Type: pub.Type()}, nil
}
