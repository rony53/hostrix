package auth

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 default; SHA-1 in HMAC is not weakened by collision attacks
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"time"

	"github.com/hostrix/hostrix/internal/crypto"
)

const totpPeriod = 30

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a 160-bit base32 secret.
func NewTOTPSecret() string { return b32.EncodeToString(crypto.RandomBytes(20)) }

// TOTPCode computes the 6-digit code for the secret at time t.
func TOTPCode(secret string, t time.Time) (string, error) {
	return totpAtStep(secret, t.Unix()/totpPeriod)
}

func totpAtStep(secret string, step int64) (string, error) {
	key, err := b32.DecodeString(secret)
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step)) //nolint:gosec // G115: a time step is never negative
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[off])&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	return fmt.Sprintf("%06d", bin%1000000), nil
}

// VerifyTOTP accepts the code for the current step +/- 1 (clock skew) and returns the matched
// step so the caller can reject replays (store the step and require step > last).
func VerifyTOTP(secret, code string, now time.Time) (step int64, ok bool) {
	if len(code) != 6 {
		return 0, false
	}
	cur := now.Unix() / totpPeriod
	for d := int64(-1); d <= 1; d++ {
		want, err := totpAtStep(secret, cur+d)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return cur + d, true
		}
	}
	return 0, false
}

// OTPAuthURL builds the provisioning URI for authenticator apps.
func OTPAuthURL(issuer, account, secret string) string {
	v := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + v.Encode()
}

// NewRecoveryCodes returns n human-friendly single-use codes (plaintext, show once) and their hashes.
func NewRecoveryCodes(n int) (plain, hashes []string) {
	for i := 0; i < n; i++ {
		raw := crypto.RandomPassword(10)
		c := raw[:5] + "-" + raw[5:]
		plain = append(plain, c)
		hashes = append(hashes, crypto.SHA256Hex(c))
	}
	return
}
