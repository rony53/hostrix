package install

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/agent/platform"
	"github.com/hostrix/hostrix/internal/certs"
	"github.com/hostrix/hostrix/internal/config"
	"github.com/hostrix/hostrix/internal/crypto"
)

// reinstaller is an installer run with --force against a server rooted in a temporary directory.
func reinstaller(t *testing.T, root string, o Options) *installer {
	t.Helper()
	o.Force, o.Root = true, root
	if o.Out == nil {
		o.Out = io.Discard
	}
	in := &installer{Options: o, cfg: config.Default(), host: "panel.example.com"}
	in.owner = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	return in
}

func put(t *testing.T, path string, b []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, mode); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestForcedReinstallKeepsEncryptedDataReadable(t *testing.T) {
	in := reinstaller(t, t.TempDir(), Options{})
	master, agent := in.path(in.cfg.Security.MasterKeyFile), in.path(in.cfg.Agent.KeyFile)
	old, _ := crypto.GenerateKey()
	oldAgent, _ := crypto.GenerateKey()
	put(t, master, old[:], 0o600)
	put(t, agent, oldAgent[:], 0o600)
	sealed, err := old.Seal([]byte("totp secret"), []byte("users.totp:1"))
	if err != nil {
		t.Fatal(err)
	}

	if err := in.keys(context.Background()); err != nil {
		t.Fatal(err)
	}

	k, err := crypto.LoadKey(master)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := k.Open(sealed, []byte("users.totp:1")); err != nil || string(plain) != "totp secret" {
		t.Errorf("data sealed before the reinstall can no longer be read: %v", err)
	}
	if !bytes.Equal(read(t, agent), oldAgent[:]) {
		t.Error("the agent key was replaced")
	}
	for p, want := range map[string]os.FileMode{master: 0o400, agent: 0o440} {
		if st, err := os.Stat(p); err != nil || st.Mode().Perm() != want {
			t.Errorf("%s: mode must be put back to %o, got %v %v", p, want, st.Mode().Perm(), err)
		}
	}
}

func TestInstallCreatesMissingAndEmptyKeys(t *testing.T) {
	in := reinstaller(t, t.TempDir(), Options{})
	master, agent := in.path(in.cfg.Security.MasterKeyFile), in.path(in.cfg.Agent.KeyFile)
	put(t, agent, nil, 0o600) // left behind by an interrupted install: nothing was ever encrypted with it
	if err := os.MkdirAll(filepath.Dir(master), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := in.keys(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{master, agent} {
		if _, err := crypto.LoadKey(p); err != nil {
			t.Error(err)
		}
	}
}

func TestReinstallNeverOverwritesADamagedKey(t *testing.T) {
	in := reinstaller(t, t.TempDir(), Options{})
	master := in.path(in.cfg.Security.MasterKeyFile)
	put(t, in.path(in.cfg.Agent.KeyFile), bytes.Repeat([]byte{1}, 32), 0o600)
	damaged := []byte("0123456789abcdef0123456789abcdef\n") // e.g. saved by an editor
	put(t, master, damaged, 0o600)
	err := in.keys(context.Background())
	if err == nil || !strings.Contains(err.Error(), "master.key") {
		t.Errorf("want an error naming the damaged key, got %v", err)
	}
	if !bytes.Equal(read(t, master), damaged) {
		t.Error("the damaged key was overwritten")
	}
}

func TestReinstallWarnsWhenTheMasterKeyOfAnExistingPanelIsGone(t *testing.T) {
	var out strings.Builder
	in := reinstaller(t, t.TempDir(), Options{Out: &out})
	put(t, in.path(in.cfg.PanelDB()), []byte("db"), 0o600)
	put(t, in.path(in.cfg.Agent.KeyFile), bytes.Repeat([]byte{1}, 32), 0o600)
	if err := in.keys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "WARNING") || !strings.Contains(out.String(), "master.key") {
		t.Errorf("no warning about the lost master key:\n%s", out.String())
	}
}

const customConfig = `# set by the administrator
[api]
admin_listen = ":9443"
tls_cert = "/etc/hostrix/tls/own.crt"
tls_key = "/etc/hostrix/tls/own.key"
`

func TestForcedReinstallKeepsTheConfiguration(t *testing.T) {
	if p, err := platform.Detect(); err != nil || p.Supported() != nil {
		t.Skip("needs a supported distribution")
	}
	root := t.TempDir()
	in := reinstaller(t, root, Options{})
	conf := in.path("/etc/hostrix/hostrix.toml")
	put(t, conf, []byte(customConfig), 0o600)
	ctx := context.Background()
	if err := in.preflight(ctx); err != nil {
		t.Fatal(err)
	}
	if in.cfg.API.AdminListen != ":9443" || in.cfg.API.TLSCert != "/etc/hostrix/tls/own.crt" || in.cfg.API.UserListen != ":2083" {
		t.Errorf("the installer ignores the existing configuration: %+v", in.cfg.API)
	}
	if err := in.writeConfig(ctx); err != nil {
		t.Fatal(err)
	}
	if got := string(read(t, conf)); got != customConfig {
		t.Errorf("hostrix.toml was rewritten:\n%s", got)
	}
	if st, _ := os.Stat(conf); st.Mode().Perm() != 0o640 {
		t.Errorf("mode %o, want 640", st.Mode().Perm())
	}
}

func TestReinstallRefusesAnUnreadableConfiguration(t *testing.T) {
	if p, err := platform.Detect(); err != nil || p.Supported() != nil {
		t.Skip("needs a supported distribution")
	}
	in := reinstaller(t, t.TempDir(), Options{})
	conf := in.path("/etc/hostrix/hostrix.toml")
	put(t, conf, []byte("[api\nbroken"), 0o600)
	if err := in.preflight(context.Background()); err == nil || !strings.Contains(err.Error(), "hostrix.toml") {
		t.Errorf("want an error naming hostrix.toml before anything changes, got %v", err)
	}
}

func TestFirstInstallWritesTheConfiguration(t *testing.T) {
	in := reinstaller(t, t.TempDir(), Options{})
	conf := in.path("/etc/hostrix/hostrix.toml")
	put(t, conf, nil, 0o600) // empty: left by an interrupted install
	if err := in.writeConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c, err := config.Load(conf, false); err != nil || c.API.AdminListen != ":2087" || len(read(t, conf)) == 0 {
		t.Errorf("config not written: %v", err)
	}
}

func pair(t *testing.T, host string, valid time.Duration) (crt, key []byte) {
	t.Helper()
	crt, key, err := certs.SelfSigned([]string{host}, []net.IP{net.ParseIP("127.0.0.1")}, valid)
	if err != nil {
		t.Fatal(err)
	}
	return crt, key
}

func TestForcedReinstallAndThePanelCertificate(t *testing.T) {
	good, goodKey := pair(t, "panel.example.com", 400*24*time.Hour)
	old, oldKey := pair(t, "panel.example.com", 24*time.Hour)
	for _, c := range []struct {
		name     string
		crt, key []byte
		hostname string // --hostname
		replaced bool
		fails    bool
	}{
		{name: "working certificate is kept", crt: good, key: goodKey},
		{name: "kept when --hostname is covered", crt: good, key: goodKey, hostname: "panel.example.com"},
		{name: "self-signed renewed for a new --hostname", crt: good, key: goodKey, hostname: "new.example.com", replaced: true},
		{name: "self-signed renewed when about to expire", crt: old, key: oldKey, replaced: true},
		{name: "key missing", crt: good, replaced: true},
		{name: "certificate and key do not match", crt: good, key: oldKey, fails: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := reinstaller(t, t.TempDir(), Options{Hostname: c.hostname})
			if c.hostname != "" {
				in.host = c.hostname
			}
			crt, key := in.path(in.cfg.API.TLSCert), in.path(in.cfg.API.TLSKey)
			put(t, crt, c.crt, 0o644)
			if c.key != nil {
				put(t, key, c.key, 0o600)
			}
			err := in.tls(context.Background())
			if (err != nil) != c.fails {
				t.Fatalf("error = %v", err)
			}
			if got := !bytes.Equal(read(t, crt), c.crt); got != c.replaced {
				t.Errorf("replaced = %v, want %v", got, c.replaced)
			}
			if !c.fails {
				if _, err := tls.LoadX509KeyPair(crt, key); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

func TestACertificateFromAnAuthorityIsNeverReplaced(t *testing.T) {
	in := reinstaller(t, t.TempDir(), Options{Hostname: "new.example.com"})
	crtPEM, keyPEM := caSigned(t, "panel.example.com", time.Hour) // expiring and for another name
	crt, key := in.path(in.cfg.API.TLSCert), in.path(in.cfg.API.TLSKey)
	put(t, crt, crtPEM, 0o644)
	put(t, key, keyPEM, 0o600)
	if err := in.tls(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read(t, crt), crtPEM) || !bytes.Equal(read(t, key), keyPEM) {
		t.Error("an administrator's own certificate was replaced")
	}
}

func TestForcedReinstallKeepsTheFTPCertificate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("writes root-owned files")
	}
	in := reinstaller(t, t.TempDir(), Options{})
	crt, key := pair(t, "ftp.example.com", 400*24*time.Hour)
	file := in.path("/etc/ssl/private/pure-ftpd.pem")
	own := append(append([]byte{}, key...), crt...)
	put(t, file, own, 0o600)
	if err := in.pureftpd(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read(t, file), own) {
		t.Error("the FTP certificate was replaced")
	}
}

// caSigned returns a certificate issued by a separate authority, as an administrator would install.
func caSigned(t *testing.T, host string, valid time.Duration) (certPEM, keyPEM []byte) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(valid)}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(valid)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}
