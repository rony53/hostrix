package web

import (
	"strings"
	"testing"
)

func TestWAFCanBeSwitchedOffForOneSite(t *testing.T) {
	with := testEnv
	with.ModSecurity = true
	s := baseSpec()
	s.SSL, s.ForceHTTPS = true, true
	out, err := RenderVhost(with, &s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "modsecurity") {
		t.Errorf("a site is checked unless switched off:\n%s", out)
	}
	s.WAFOff = true
	out, err = RenderVhost(with, &s)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Count(out, "\n    modsecurity off;"), strings.Count(out, "\nserver {"); want == 0 || got != want {
		t.Errorf("every server block of the site must switch it off (%d of %d):\n%s", got, want, out)
	}
	// nginx refuses the directive when the module is not there
	out, err = RenderVhost(testEnv, &s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "modsecurity") {
		t.Errorf("no directive without the module:\n%s", out)
	}
}
