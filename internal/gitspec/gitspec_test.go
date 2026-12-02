package gitspec

import "testing"

func TestRules(t *testing.T) {
	for _, ok := range []string{"https://github.com/rony53/hostrix.git", "https://git.example.com:8443/a/b",
		"git@github.com:rony53/hostrix.git", "ssh://git@example.com:22/srv/repo.git"} {
		if err := Repo(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "file:///etc", "ext::sh -c id", "http://example.com/r", "https://user:pw@example.com/r",
		"-oProxyCommand=x@h:r", "git@-oProxyCommand:r", "git@host:-r", "https://example.com/r;id", "/home/bobby/repo", "ssh://-oX/r"} {
		if Repo(bad) == nil {
			t.Errorf("accepted repository %q", bad)
		}
	}
	for _, bad := range []string{"", "-x", "a..b", "a b", "x/", "x.lock"} {
		if Branch(bad) == nil {
			t.Errorf("accepted branch %q", bad)
		}
	}
	for _, bad := range []string{".", "", "../bobby", ".ssh", "a/.hidden", "/etc"} {
		if _, err := Dir(bad); err == nil {
			t.Errorf("accepted folder %q", bad)
		}
	}
	if d, err := Dir("domains/example.com/public_html"); err != nil || d != "domains/example.com/public_html" {
		t.Errorf("%q %v", d, err)
	}
}
