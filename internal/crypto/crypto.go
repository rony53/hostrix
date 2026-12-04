// Package crypto implements secrets-at-rest (AES-256-GCM envelope) and token helpers.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
)

// Key is a 256-bit symmetric key.
type Key [32]byte

// GenerateKey returns a fresh random key.
func GenerateKey() (Key, error) {
	var k Key
	_, err := rand.Read(k[:])
	return k, err
}

// LoadKey reads a raw 32-byte key file and refuses files that are world-accessible.
func LoadKey(path string) (Key, error) {
	var k Key
	st, err := os.Stat(path)
	if err != nil {
		return k, err
	}
	if st.Mode().Perm()&0o007 != 0 {
		return k, fmt.Errorf("key file %s is accessible by others (mode %o)", path, st.Mode().Perm())
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the key path comes from the server configuration
	if err != nil {
		return k, err
	}
	if len(b) != len(k) {
		return k, fmt.Errorf("key file %s must be exactly 32 bytes", path)
	}
	copy(k[:], b)
	return k, nil
}

// Seal encrypts plain with a random nonce; output is nonce||ciphertext. aad binds the
// ciphertext to its context (e.g. "users.totp:<id>") so blobs cannot be swapped between rows.
func (k Key) Seal(plain, aad []byte) ([]byte, error) {
	gcm, err := k.gcm()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, aad), nil
}

// Open reverses Seal.
func (k Key) Open(blob, aad []byte) ([]byte, error) {
	gcm, err := k.gcm()
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	n := gcm.NonceSize()
	return gcm.Open(nil, blob[:n], blob[n:], aad)
}

func (k Key) gcm() (cipher.AEAD, error) {
	b, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// RandomBytes returns n random bytes.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error()) // unrecoverable: no entropy
	}
	return b
}

// RandomToken returns n random bytes as unpadded base64url.
func RandomToken(n int) string { return base64.RawURLEncoding.EncodeToString(RandomBytes(n)) }

// SHA256Hex hashes high-entropy tokens for storage (never use for passwords).
func SHA256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// Equal compares two strings in constant time.
func Equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

const passAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

// RandomPassword returns an n-character password from an unambiguous alphabet (unbiased).
func RandomPassword(n int) string {
	out := make([]byte, 0, n)
	limit := 256 - (256 % len(passAlphabet))
	for len(out) < n {
		for _, b := range RandomBytes(n * 2) {
			if int(b) < limit && len(out) < n {
				out = append(out, passAlphabet[int(b)%len(passAlphabet)])
			}
		}
	}
	return string(out)
}
