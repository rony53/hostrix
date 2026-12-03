package install

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/hostrix/hostrix/internal/certs"
)

// primaryIP returns the first non-loopback global unicast address (for the printed URL / SANs).
func primaryIP() string {
	for _, ip := range localIPs() {
		if ip.To4() != nil {
			return ip.String()
		}
	}
	for _, ip := range localIPs() {
		return "[" + ip.String() + "]"
	}
	return "SERVER_IP"
}

func localIPs() []net.IP {
	addrs, _ := net.InterfaceAddrs()
	var out []net.IP
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.IsGlobalUnicast() && !n.IP.IsLoopback() {
			out = append(out, n.IP)
		}
	}
	return out
}

// selfSigned builds a certificate valid for host, localhost and the given IPs.
func selfSigned(host string, ips []net.IP, valid time.Duration) (certPEM, keyPEM []byte, err error) {
	return certs.SelfSigned([]string{host, "localhost"}, append([]net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback}, ips...), valid)
}

func (in *installer) tls(ctx context.Context) error {
	_, gid, err := in.hostrixIDs()
	if err != nil {
		return err
	}
	crt, key := in.path(in.cfg.API.TLSCert), in.path(in.cfg.API.TLSKey)
	if keep, err := in.keepCertificate(crt, key); err != nil {
		return err
	} else if keep {
		in.p("      certificate exists; keeping it")
		return nil
	}
	c, k, err := selfSigned(in.host, localIPs(), 825*24*time.Hour)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(crt), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(crt, c, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(key, k, 0o440); err != nil {
		return err
	}
	if err := os.Chmod(key, 0o440); err != nil {
		return err
	}
	return os.Chown(key, in.rootUID(), gid) // root-owned, readable by the hostrix group only
}
