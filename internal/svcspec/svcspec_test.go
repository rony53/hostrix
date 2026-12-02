package svcspec

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func edKey(t *testing.T) string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func rsaKey(t *testing.T, bits int) string {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := ssh.NewPublicKey(&k.PublicKey)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p)))
}

func TestParseKey(t *testing.T) {
	k, err := ParseKey(edKey(t) + " laptop@home")
	if err != nil || !strings.HasPrefix(k.Line, "ssh-ed25519 ") || !strings.HasSuffix(k.Line, " laptop@home") || !strings.HasPrefix(k.Fingerprint, "SHA256:") {
		t.Fatalf("%+v %v", k, err)
	}
	if _, err := ParseKey(rsaKey(t, 2048)); err != nil {
		t.Errorf("rsa2048: %v", err)
	}
	if _, err := ParseKey(rsaKey(t, 1024)); err == nil {
		t.Error("rsa1024 accepted")
	}
	// options are refused (a tenant must not add command= / permitopen= / from= themselves)
	for _, bad := range []string{
		`command="/bin/sh" ` + edKey(t), `no-pty ` + edKey(t), `from="*" ` + edKey(t), "", "ssh-ed25519 AAAA", "garbage",
		edKey(t) + "\n" + edKey(t), edKey(t) + "\x00", "ssh-dss AAAAB3NzaC1kc3MAAACBAP",
	} {
		if _, err := ParseKey(bad); err == nil {
			t.Errorf("accepted %.40q", bad)
		}
	}
	// comments cannot smuggle options or newlines
	k, err = ParseKey(edKey(t) + ` x" command="evil`)
	if err != nil || strings.ContainsAny(k.Line, `"=`) {
		t.Errorf("comment not sanitised: %+v %v", k, err)
	}
}

func TestFTPUsername(t *testing.T) {
	for _, n := range []string{"alice_ftp", "alice_dev1"} {
		if FTPUsername("alice", n) != nil {
			t.Errorf("%q rejected", n)
		}
	}
	for _, n := range []string{"ftp", "bobby_ftp", "alice_", "alice_FTP", "alice_a-b", "alice_a:b", "alice_" + strings.Repeat("a", 17), "alicex_a"} {
		if FTPUsername("alice", n) == nil {
			t.Errorf("%q accepted", n)
		}
	}
}
