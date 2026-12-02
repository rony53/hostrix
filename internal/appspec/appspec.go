// Package appspec validates Node.js applications (shared by the API and the agent).
package appspec

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hostrix/hostrix/internal/validate"
	"github.com/hostrix/hostrix/internal/webspec"
)

// Applications listen on 127.0.0.1:PORT; the panel assigns ports from this range.
const (
	MinPort = 20000
	MaxPort = 29999
	MaxEnv  = 50
)

var (
	reName   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)
	reEnvKey = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	reserved = map[string]bool{"PORT": true, "HOME": true, "USER": true, "PATH": true}
)

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", validate.ErrInvalid, fmt.Sprintf(format, a...))
}

func Name(s string) error {
	if !reName.MatchString(s) {
		return bad("name: lowercase letters, digits and dashes, at most 31")
	}
	return nil
}

// Dir is the application folder, relative to the home.
func Dir(s string) (string, error) {
	d, err := webspec.ValidateRelDir("app folder", s)
	if err != nil {
		return "", err
	}
	if d == "." || d == "" {
		return "", bad("the application needs its own folder")
	}
	return d, nil
}

// Entry is the JavaScript file node starts, relative to the application folder.
func Entry(s string) (string, error) {
	e, err := webspec.ValidateRelDir("startup file", s)
	if err != nil {
		return "", err
	}
	switch path.Ext(e) {
	case ".js", ".mjs", ".cjs":
		return e, nil
	}
	return "", bad("startup file must end in .js, .mjs or .cjs")
}

func Port(p int) error {
	if p < MinPort || p > MaxPort {
		return bad("port out of range")
	}
	return nil
}

// Env checks environment variables: values are single lines.
func Env(m map[string]string) error {
	if len(m) > MaxEnv {
		return bad("at most %d environment variables", MaxEnv)
	}
	for k, v := range m {
		if !reEnvKey.MatchString(k) || reserved[k] {
			return bad("environment variable %q is not allowed (use capital letters, digits, _; PORT is set for you)", k)
		}
		if len(v) > 2000 || !utf8.ValidString(v) || strings.ContainsFunc(v, unicode.IsControl) {
			return bad("value of %s must be a single line of at most 2000 characters", k)
		}
	}
	return nil
}
