//go:build linux

package jailshell

import (
	"slices"
	"strings"
	"testing"
)

func TestArgsIsolation(t *testing.T) {
	a := Args("/home/alice", "alice", []string{"/bin/bash", "-l"}, "xterm", func(string) bool { return true })
	line := strings.Join(a, " ")
	for _, want := range []string{"--unshare-pid", "--die-with-parent", "--new-session", "--clearenv", "--tmpfs /tmp",
		"--bind /home/alice /home/alice", "--ro-bind /usr /usr", "--setenv HOME /home/alice", "-- /bin/bash -l"} {
		if !strings.Contains(line, want) {
			t.Errorf("missing %q in %s", want, line)
		}
	}
	// nothing but the user's own home is writable
	for i, x := range a {
		if x == "--bind" && a[i+1] != "/home/alice" {
			t.Errorf("unexpected writable bind %s", a[i+1])
		}
	}
	// no other tenant's home, no /etc/passwd or /etc/shadow, no network unshare surprises
	for _, forbidden := range []string{"/home\x00", "/etc/shadow", "/etc/passwd", "/var", "/root"} {
		if slices.Contains(a, forbidden) {
			t.Errorf("%s must not be bound", forbidden)
		}
	}
	// missing optional files are skipped
	b := Args("/home/alice", "alice", []string{"/bin/true"}, "", func(p string) bool { return p == "/usr" })
	if strings.Contains(strings.Join(b, " "), "/etc/php") {
		t.Error("absent path was bound")
	}
	if strings.Contains(strings.Join(b, " "), "TERM") {
		t.Error("empty TERM must not be exported")
	}
}
