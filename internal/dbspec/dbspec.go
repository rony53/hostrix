// Package dbspec holds the grammars for everything that is interpolated into SQL by the agent:
// identifiers, hosts, privileges and password hashes. Nothing else may reach a statement.
package dbspec

import (
	"crypto/sha1" //nolint:gosec // G505: MariaDB mysql_native_password is defined as SHA-1
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/ronbd/ronbd/internal/validate"
)

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", validate.ErrInvalid, fmt.Sprintf(format, a...))
}

var (
	reSuffix = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)
	reHash   = regexp.MustCompile(`^\*[0-9A-F]{40}$`)
	reIdent  = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
)

// MaxNameLen is MariaDB's limit for database names (user names allow more, we use the same cap).
const MaxNameLen = 64

// Prefixed validates "<account>_<suffix>" for the given account and returns the full name.
func Prefixed(account, name string) (string, error) {
	if err := validate.Username(account); err != nil {
		return "", err
	}
	pre := account + "_"
	if !strings.HasPrefix(name, pre) {
		return "", bad("name must start with %q", pre)
	}
	if !reSuffix.MatchString(name[len(pre):]) {
		return "", bad("after %q use 1-40 lowercase letters, digits or underscores", pre)
	}
	if len(name) > MaxNameLen {
		return "", bad("name too long (max %d)", MaxNameLen)
	}
	return name, nil
}

// Ident validates an already-prefixed identifier used inside backticks or quotes.
func Ident(name string) error {
	if !reIdent.MatchString(name) {
		return bad("invalid identifier")
	}
	return nil
}

// Hash validates a mysql_native_password hash ("*" + 40 upper-case hex).
func Hash(h string) error {
	if !reHash.MatchString(h) {
		return bad("invalid password hash")
	}
	return nil
}

// Host validates a MariaDB host part: localhost, an IPv4/IPv6 address, or IPv4 "a.b.c.d/m.m.m.m".
func Host(h string) error {
	if h == "localhost" {
		return nil
	}
	if ip, mask, ok := strings.Cut(h, "/"); ok {
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is4() {
			return bad("invalid network %q", h)
		}
		m, err := netip.ParseAddr(mask)
		if err != nil || !m.Is4() {
			return bad("invalid netmask in %q", h)
		}
		return nil
	}
	if _, err := netip.ParseAddr(h); err != nil {
		return bad("invalid host %q", h)
	}
	return nil
}

// HostFromCIDR converts "203.0.113.0/24" or an address into a MariaDB host pattern.
func HostFromCIDR(s string) (string, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		if !p.Addr().Is4() {
			if p.Bits() == 128 {
				return p.Addr().String(), nil
			}
			return "", bad("IPv6 networks are not supported by MariaDB host patterns; use single addresses")
		}
		if p.Bits() == 0 {
			return "", bad("0.0.0.0/0 would allow the whole internet")
		}
		m := uint32(0xffffffff) << (32 - p.Bits())
		mask := netip.AddrFrom4([4]byte{byte(m >> 24), byte(m >> 16), byte(m >> 8), byte(m)}) //nolint:gosec // G115: taking one byte at a time is intended
		a := p.Masked().Addr()
		if p.Bits() == 32 {
			return a.String(), nil
		}
		return a.String() + "/" + mask.String(), nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String(), nil
	}
	return "", bad("invalid address or network %q", s)
}

var privileges = map[string]string{
	"ALL": "ALL PRIVILEGES", "SELECT": "SELECT", "INSERT": "INSERT", "UPDATE": "UPDATE", "DELETE": "DELETE", "CREATE": "CREATE",
	"DROP": "DROP", "ALTER": "ALTER", "INDEX": "INDEX", "REFERENCES": "REFERENCES", "CREATE TEMPORARY TABLES": "CREATE TEMPORARY TABLES",
	"LOCK TABLES": "LOCK TABLES", "EXECUTE": "EXECUTE", "CREATE VIEW": "CREATE VIEW", "SHOW VIEW": "SHOW VIEW",
	"CREATE ROUTINE": "CREATE ROUTINE", "ALTER ROUTINE": "ALTER ROUTINE", "EVENT": "EVENT", "TRIGGER": "TRIGGER",
}

// PrivilegeNames lists accepted privileges (for the UI).
func PrivilegeNames() []string {
	out := make([]string, 0, len(privileges))
	for k := range privileges {
		out = append(out, k)
	}
	return out
}

// Privilege returns the SQL keyword for an accepted privilege.
func Privilege(p string) (string, error) {
	if v, ok := privileges[strings.ToUpper(strings.TrimSpace(p))]; ok {
		return v, nil
	}
	return "", bad("unsupported privilege %q", p)
}

// EscapeGrantDB escapes "_" and "%" so a database name in GRANT/REVOKE is literal, not a wildcard.
func EscapeGrantDB(name string) string {
	return strings.NewReplacer("_", `\_`, "%", `\%`).Replace(name)
}

// NativeHash computes the mysql_native_password hash of a password: "*" + upper(hex(sha1(sha1(pw)))).
// The agent only ever receives this hash, so no plaintext database password crosses the socket or is stored.
func NativeHash(password string) string {
	h1 := sha1.Sum([]byte(password)) //nolint:gosec // G401: required by mysql_native_password
	h2 := sha1.Sum(h1[:])            //nolint:gosec // G401: required by mysql_native_password
	return "*" + strings.ToUpper(hex.EncodeToString(h2[:]))
}
