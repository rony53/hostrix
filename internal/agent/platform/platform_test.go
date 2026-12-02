package platform

import "testing"

func TestParseAndSupported(t *testing.T) {
	cases := []struct {
		osr     string
		family  string
		support bool
	}{
		{"ID=ubuntu\nVERSION_ID=\"24.04\"\n", "debian", true},
		{"ID=ubuntu\nVERSION_ID=\"22.04\"\n", "debian", false},
		{"ID=ubuntu\nVERSION_ID=\"26.04\"\n", "debian", true},
		{"ID=debian\nVERSION_ID=\"13\"\n", "debian", true},
		{"ID=debian\nVERSION_ID=\"12\"\n", "debian", false},
		{"ID=\"almalinux\"\nVERSION_ID=\"9.4\"\n", "rhel", true},
		{"ID=\"rocky\"\nVERSION_ID=\"8.10\"\n", "rhel", false},
	}
	for _, c := range cases {
		i, err := Parse(c.osr)
		if err != nil || i.Family != c.family {
			t.Errorf("%q: %v %+v", c.osr, err, i)
			continue
		}
		if got := i.Supported() == nil; got != c.support {
			t.Errorf("%s %s supported=%v want %v", i.ID, i.VersionID, got, c.support)
		}
	}
	if _, err := Parse("ID=arch\n"); err == nil {
		t.Error("arch must be unsupported")
	}
}

func TestUnit(t *testing.T) {
	d, _ := Parse("ID=ubuntu\nVERSION_ID=24.04\n")
	r, _ := Parse("ID=rocky\nVERSION_ID=9.3\n")
	if u, _ := d.Unit("ssh"); u != "ssh.service" {
		t.Error(u)
	}
	if u, _ := r.Unit("ssh"); u != "sshd.service" {
		t.Error(u)
	}
	if _, ok := d.Unit("bash"); ok {
		t.Error("unknown service must not resolve")
	}
}
