package validate

import (
	"errors"
	"testing"
)

func TestUsername(t *testing.T) {
	ok := []string{"abc", "alice1", "a1234567890123456789012x"[:24]}
	for _, s := range ok {
		if err := Username(s); err != nil {
			t.Errorf("Username(%q) = %v, want nil", s, err)
		}
	}
	bad := []string{"", "ab", "Alice", "1abc", "a-b", "a_b", "root", "hostrix", "abcdefghijklmnopqrstuvwxy", "a b", "a\x00b", "../x"}
	for _, s := range bad {
		err := Username(s)
		if err == nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("Username(%q) = %v, want ErrInvalid", s, err)
		}
	}
}

func TestDomain(t *testing.T) {
	good := map[string]string{"Example.COM": "example.com", "a.b.example.org.": "a.b.example.org", "xn--80ak6aa92e.com": "xn--80ak6aa92e.com"}
	for in, want := range good {
		got, err := Domain(in)
		if err != nil || got != want {
			t.Errorf("Domain(%q) = %q,%v want %q", in, got, err, want)
		}
	}
	for _, s := range []string{"", "localhost", "-a.com", "a-.com", "a..com", "a.com/x", "a.com;rm", "1.2.3.4", "a b.com", "exa_mple.com", "ex\nample.com"} {
		if _, err := Domain(s); err == nil {
			t.Errorf("Domain(%q) accepted", s)
		}
	}
}

func TestEmail(t *testing.T) {
	if err := Email("john.doe+x@example.com"); err != nil {
		t.Error(err)
	}
	for _, s := range []string{"", "@x.com", "a@", "a@b", "a b@x.com", "a@x.com\n", "\"q\"@x.com"} {
		if Email(s) == nil {
			t.Errorf("Email(%q) accepted", s)
		}
	}
}

func TestRelPath(t *testing.T) {
	good := map[string]string{"public_html": "public_html", "a/b/../c": "a/c", "a//b": "a/b", "./x": "x"}
	for in, want := range good {
		got, err := RelPath(in)
		if err != nil || got != want {
			t.Errorf("RelPath(%q) = %q,%v want %q", in, got, err, want)
		}
	}
	for _, s := range []string{"", ".", "/etc/passwd", "..", "../x", "a/../../x", "a\\b", "a\x00b", "a\nb"} {
		if _, err := RelPath(s); err == nil {
			t.Errorf("RelPath(%q) accepted", s)
		}
	}
}

func TestPasswordAndRange(t *testing.T) {
	if Password("short") == nil || Password("long enough pw 1") != nil {
		t.Error("password rule wrong")
	}
	if IntRange("x", 5, 1, 4) == nil || IntRange("x", 4, 1, 4) != nil {
		t.Error("range rule wrong")
	}
}
