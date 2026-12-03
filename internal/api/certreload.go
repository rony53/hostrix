package api

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"sync"
	"time"
)

// certReloader serves the pair in the two files and loads it again when either file changes, so a
// renewed certificate needs no restart. While the files cannot be used the last good pair stays.
func certReloader(certFile, keyFile string) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	stamp := func() (s [2]time.Time) {
		for i, f := range []string{certFile, keyFile} {
			if st, err := os.Stat(f); err == nil {
				s[i] = st.ModTime()
			}
		}
		return s
	}
	load := func() (*tls.Certificate, error) {
		c, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return nil, err
		}
		return &c, nil
	}
	var mu sync.Mutex
	seen := stamp()
	current, err := load()
	if err != nil {
		return nil, err
	}
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if now := stamp(); now != seen {
			if c, err := load(); err == nil { // else try again at the next connection
				current, seen = c, now
			}
		}
		return current, nil
	}, nil
}
