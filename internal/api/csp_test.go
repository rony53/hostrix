package api

import (
	"strings"
	"testing"
)

// The panel must be allowed to POST the sign-on token to phpMyAdmin's port, and nowhere else.
func TestFormActionAllowsOnlyPhpMyAdmin(t *testing.T) {
	for host, want := range map[string]string{
		"192.168.0.192:2083":             "'self' https://192.168.0.192:2096",
		"panel.example.com":              "'self' https://panel.example.com:2096",
		"evil.test; script-src *:2087":   "'self'",
		"[2001:db8::1]:2087":             "'self'",
		"":                               "'self'",
	} {
		if got := formAction(host, "2096"); got != want {
			t.Errorf("formAction(%q) = %q", host, got)
		}
	}
	if got := formAction("panel.example.com", "2096 *"); got != "'self'" {
		t.Errorf("bad port: %q", got)
	}
	w := newWebFix(t)
	csp := w.req(w.user, "GET", "/api/v1/auth/me", nil, nil, nil).Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action 'self' https://example.com:2096;") {
		t.Errorf("header: %s", csp)
	}
}
