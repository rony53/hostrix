package install

// What a reinstall (--force) must not replace: the secret keys, the configuration file and the
// certificates of a server that is already in use.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/hostrix/hostrix/internal/config"
	"github.com/hostrix/hostrix/internal/crypto"
)

// renewBefore is how close to expiry a self-signed certificate is replaced.
const renewBefore = 30 * 24 * time.Hour

// hasContent reports whether path exists and is not empty. An empty file is what an interrupted
// install leaves behind and holds nothing worth keeping. Any other error is returned: a file that
// cannot be examined must not be overwritten.
func hasContent(path string) (bool, error) {
	st, err := os.Stat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return st.Size() > 0, nil
}

// rootUID owns the files only root may change. Test mode runs without privileges.
func (in *installer) rootUID() int {
	if in.Root != "" {
		return os.Geteuid()
	}
	return 0
}

// confPath is where hostrix.toml is read and written. It is fixed: etc_dir inside the file does
// not move the file itself.
func (in *installer) confPath() string {
	c := config.Default()
	if in.Cfg != nil {
		c = *in.Cfg
	}
	return filepath.Join(c.Paths.EtcDir, "hostrix.toml")
}

// loadExisting makes a reinstall work with the server's own configuration instead of the defaults.
func (in *installer) loadExisting(path string) error {
	if in.Cfg != nil {
		return nil
	}
	c, err := config.Load(path, false)
	if err != nil {
		return fmt.Errorf("the existing configuration cannot be read (fix %s, or move it away to start from the defaults): %w", path, err)
	}
	in.cfg = c
	return nil
}

// writeKey creates a secret key. An existing key is never replaced, not even with --force: all
// data encrypted with the master key would become unreadable.
func (in *installer) writeKey(path string, mode os.FileMode, uid, gid int) error {
	keep, err := hasContent(path)
	if err != nil {
		return err
	}
	if keep {
		st, err := os.Stat(path)
		if err != nil {
			return err
		}
		if st.Size() != int64(len(crypto.Key{})) {
			return fmt.Errorf("%s is damaged (%d bytes instead of %d): restore it from a backup; it is not overwritten", path, st.Size(), len(crypto.Key{}))
		}
	} else {
		k, err := crypto.GenerateKey()
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, k[:], mode); err != nil {
			return err
		}
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	return os.Chown(path, uid, gid)
}

// keepCertificate reports whether the certificate in crtFile/keyFile (the same file for a
// combined PEM) stays. Only a missing one, or a self-signed one that is about to expire or does not
// cover an explicitly requested host name, is replaced.
func (in *installer) keepCertificate(crtFile, keyFile string) (bool, error) {
	for _, f := range []string{crtFile, keyFile} {
		ok, err := hasContent(f)
		if err != nil || !ok {
			return false, err
		}
	}
	pair, err := tls.LoadX509KeyPair(crtFile, keyFile)
	if err != nil {
		return false, fmt.Errorf("the certificate %s and key %s cannot be used (%w): repair them, or move them away to get new self-signed ones", crtFile, keyFile, err)
	}
	c, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false, err
	}
	expiring := time.Until(c.NotAfter) < renewBefore
	wrongName := in.Hostname != "" && c.VerifyHostname(in.Hostname) != nil
	if !bytes.Equal(c.RawIssuer, c.RawSubject) { // issued by an authority: the administrator's own
		if expiring || wrongName {
			in.p("      WARNING: %s is kept, but it expires %s or does not cover the host name", crtFile, c.NotAfter.Format("2006-01-02"))
		}
		return true, nil
	}
	return !expiring && !wrongName, nil
}
