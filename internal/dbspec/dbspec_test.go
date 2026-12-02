package dbspec

import "testing"

func TestPrefixed(t *testing.T) {
	for _, n := range []string{"alice_shop", "alice_a", "alice_wp_2024"} {
		if _, err := Prefixed("alice", n); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range []string{"shop", "bobby_shop", "alice_", "alice_Shop", "alice_a-b", "alice_a b", "alice_`x", "alice_a;drop", "alice_'", "alicex_shop", "ALICE_shop", "alice_\n"} {
		if _, err := Prefixed("alice", n); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
	long := "alice_" + string(make([]byte, 0))
	for i := 0; i < 70; i++ {
		long += "a"
	}
	if _, err := Prefixed("alice", long); err == nil {
		t.Error("overlong accepted")
	}
	if _, err := Prefixed("root", "root_x"); err == nil {
		t.Error("reserved account accepted")
	}
}

func TestHashHostPrivilege(t *testing.T) {
	if Hash("*94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29") != nil {
		t.Error("valid hash rejected")
	}
	for _, h := range []string{"", "*abc", "94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29", "*94bdcebe19083ce2a1f959fd02f964c7af4cfc29", "*94BDCEBE19083CE2A1F959FD02F964C7AF4CFC2'", "*94BDCEBE19083CE2A1F959FD02F964C7AF4CFC29\n"} {
		if Hash(h) == nil {
			t.Errorf("hash %q accepted", h)
		}
	}
	for _, h := range []string{"localhost", "203.0.113.7", "2001:db8::1", "10.0.0.0/255.0.0.0"} {
		if Host(h) != nil {
			t.Errorf("host %q rejected", h)
		}
	}
	for _, h := range []string{"%", "", "evil.example.com", "1.2.3.4'; DROP", "10.0.0.0/8", "::/0", "1.2.3.4/xyz", "localhost "} {
		if Host(h) == nil {
			t.Errorf("host %q accepted", h)
		}
	}
	for _, p := range []string{"select", "ALL", "create temporary tables"} {
		if _, err := Privilege(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{"GRANT OPTION", "FILE", "SUPER", "PROCESS", "ALL PRIVILEGES ON *.*", "SELECT, FILE", ""} {
		if _, err := Privilege(p); err == nil {
			t.Errorf("privilege %q accepted (dangerous)", p)
		}
	}
}

func TestHostFromCIDR(t *testing.T) {
	cases := map[string]string{"203.0.113.0/24": "203.0.113.0/255.255.255.0", "203.0.113.9": "203.0.113.9", "198.51.100.5/32": "198.51.100.5", "2001:db8::5": "2001:db8::5", "10.1.2.3/8": "10.0.0.0/255.0.0.0"}
	for in, want := range cases {
		got, err := HostFromCIDR(in)
		if err != nil || got != want {
			t.Errorf("%q => %q,%v want %q", in, got, err, want)
		}
		if err == nil && Host(got) != nil {
			t.Errorf("converted host %q fails Host()", got)
		}
	}
	for _, in := range []string{"0.0.0.0/0", "2001:db8::/32", "abc", "", "1.2.3.4; x"} {
		if _, err := HostFromCIDR(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestEscapeGrantDB(t *testing.T) {
	if got := EscapeGrantDB("alice_shop"); got != `alice\_shop` {
		t.Error(got)
	}
	if got := EscapeGrantDB("a%b_c"); got != `a\%b\_c` {
		t.Error(got)
	}
}

func TestNativeHash(t *testing.T) {
	// well-known vector: PASSWORD('password') in MySQL/MariaDB
	if got := NativeHash("password"); got != "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19" {
		t.Errorf("hash %s", got)
	}
	if Hash(NativeHash("anything at all")) != nil {
		t.Error("produced hash fails own grammar")
	}
}
