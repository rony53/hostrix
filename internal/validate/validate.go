// Package validate holds the narrow input grammars shared by the API and the agent.
// Rule: allowlists only. Anything that ends up in a command line, path, or config file
// must pass through one of these functions first.
package validate

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// ErrInvalid is wrapped by every validation failure so callers can map it to HTTP 422.
var ErrInvalid = errors.New("invalid input")

func bad(field, msg string) error { return fmt.Errorf("%w: %s: %s", ErrInvalid, field, msg) }

var (
	reUsername = regexp.MustCompile(`^[a-z][a-z0-9]{2,23}$`)
	reLabel    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reLocal    = regexp.MustCompile(`^[a-z0-9][a-z0-9._%+-]{0,63}$`)
	reRole     = regexp.MustCompile(`^(admin|reseller|user)$`)
)

// reserved names must never become tenant accounts.
var reserved = map[string]bool{
	"root": true, "admin": true, "administrator": true, "daemon": true, "bin": true, "sys": true,
	"sync": true, "games": true, "man": true, "lp": true, "mail": true, "news": true, "uucp": true,
	"proxy": true, "backup": true, "list": true, "irc": true, "nobody": true, "sshd": true,
	"nginx": true, "apache": true, "mysql": true, "mariadb": true, "postfix": true, "dovecot": true,
	"dovenull": true, "vmail": true, "pdns": true, "redis": true, "postgres": true, "hostrix": true,
	"clamav": true, "rspamd": true, "opendkim": true, "systemd": true, "ftp": true, "www": true,
	"wwwdata": true, "operator": true, "test": true, "user": true,
}

// Username validates a panel/Linux account name: ^[a-z][a-z0-9]{2,23}$ and not reserved.
func Username(s string) error {
	if !reUsername.MatchString(s) {
		return bad("username", "must be 3-24 chars, lowercase letters and digits, starting with a letter")
	}
	if reserved[s] {
		return bad("username", "name is reserved")
	}
	return nil
}

// Role validates a role name.
func Role(s string) error {
	if !reRole.MatchString(s) {
		return bad("role", "must be admin, reseller or user")
	}
	return nil
}

// Domain validates and normalises an ASCII domain name (IDNs must be supplied as punycode).
func Domain(s string) (string, error) {
	// No whitespace trimming: a trailing newline/space must be rejected, never silently normalised.
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if len(s) < 3 || len(s) > 253 {
		return "", bad("domain", "length must be 3-253")
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", bad("domain", "must contain at least two labels")
	}
	for _, l := range labels {
		if !reLabel.MatchString(l) {
			return "", bad("domain", "invalid label "+fmt.Sprintf("%q", l))
		}
	}
	if regexp.MustCompile(`^[0-9]+$`).MatchString(labels[len(labels)-1]) {
		return "", bad("domain", "top-level label must not be numeric")
	}
	return s, nil
}

// Email validates a simple, conservative address (no quoted local parts, no IP literals).
func Email(s string) error {
	s = strings.ToLower(s)
	at := strings.LastIndexByte(s, '@')
	if at < 1 || len(s) > 254 {
		return bad("email", "invalid address")
	}
	if !reLocal.MatchString(s[:at]) {
		return bad("email", "invalid local part")
	}
	if _, err := Domain(s[at+1:]); err != nil {
		return bad("email", "invalid domain")
	}
	return nil
}

// RelPath validates a path that must stay inside a base directory. It returns the cleaned,
// slash-separated relative path. Absolute paths, "..", NUL and control characters are rejected.
func RelPath(s string) (string, error) {
	if s == "" || len(s) > 1024 {
		return "", bad("path", "empty or too long")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", bad("path", "control characters not allowed")
		}
	}
	if strings.HasPrefix(s, "/") || strings.Contains(s, `\`) {
		return "", bad("path", "must be relative with forward slashes")
	}
	c := path.Clean(s)
	if c == ".." || strings.HasPrefix(c, "../") || strings.Contains(c, "/../") {
		return "", bad("path", "must stay inside the base directory")
	}
	if c == "." {
		return "", bad("path", "empty")
	}
	return c, nil
}

// Password enforces minimum strength for panel passwords.
func Password(s string) error {
	if len(s) < 12 || len(s) > 128 {
		return bad("password", "must be 12-128 characters")
	}
	return nil
}

// IntRange checks lo <= v <= hi.
func IntRange(field string, v, lo, hi int64) error {
	if v < lo || v > hi {
		return bad(field, fmt.Sprintf("must be between %d and %d", lo, hi))
	}
	return nil
}
