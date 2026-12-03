package api

import (
	"strings"
	"testing"
)

// The panel must be allowed to POST sign-on tokens to phpMyAdmin's and webmail's ports, and nowhere else.
func TestFormActionAllowsOnlySignOnPorts(t *testing.T) {
	for host, want := range map[string]string{
		"192.168.0.192:2083":             "'self' https://192.168.0.192:2096 https://192.168.0.192:2095",
		"panel.example.com":              "'self' https://panel.example.com:2096 https://panel.example.com:2095",
		"evil.test; script-src *:2087":   "'self'",
		"[2001:db8::1]:2087":             "'self'",
		"":                               "'self'",
	} {
		if got := formAction(host, "2096", "2095"); got != want {
			t.Errorf("formAction(%q) = %q", host, got)
		}
	}
	if got := formAction("panel.example.com", "2096 *"); got != "'self'" {
		t.Errorf("bad port: %q", got)
	}
	w := newWebFix(t)
	csp := w.req(w.user, "GET", "/api/v1/auth/me", nil, nil, nil).Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action 'self' https://example.com:2096 https://example.com:2095;") {
		t.Errorf("header: %s", csp)
	}
}
