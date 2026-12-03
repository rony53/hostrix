package api

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Browsers try http:// when an address is typed without a scheme, such as
// "server.example.com:2083". The panel ports speak only HTTPS, so such a visitor is sent there.

// redirectPlainHTTP wraps the listener of an HTTPS server.
func redirectPlainHTTP(l net.Listener) net.Listener { return plainListener{l} }

type plainListener struct{ net.Listener }

func (l plainListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &sniffConn{Conn: c}, nil
}

// sniffConn looks at the first bytes inside Read, so a slow visitor never holds up Accept and the
// server's handshake time limit applies.
type sniffConn struct {
	net.Conn
	seen bool
}

const tlsHandshakeRecord = 0x16

var errPlainHTTP = errors.New("not a TLS connection on an HTTPS port")

func (c *sniffConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.seen || n == 0 {
		return n, err
	}
	c.seen = true
	if p[0] == tlsHandshakeRecord {
		return n, err
	}
	c.redirect(bytes.Clone(p[:n]))
	return 0, errPlainHTTP
}

// redirect answers a plain HTTP request with the same address over HTTPS; anything else gets nothing.
func (c *sniffConn) redirect(start []byte) {
	r, err := http.ReadRequest(bufio.NewReader(io.LimitReader(io.MultiReader(bytes.NewReader(start), c.Conn), 8<<10)))
	if err != nil {
		return
	}
	u, err := url.Parse("https://" + r.Host)
	if err != nil || u.Host != r.Host || u.Hostname() == "" {
		return
	}
	host := r.Host
	if u.Port() == "" {
		if _, port, err := net.SplitHostPort(c.LocalAddr().String()); err == nil {
			host = net.JoinHostPort(u.Hostname(), port)
		}
	}
	path := r.URL.RequestURI()
	if !strings.HasPrefix(path, "/") {
		path = "/"
	}
	// 307, not 301: a browser must not remember this if the port is later used differently
	_, _ = fmt.Fprintf(c.Conn, "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://%s%s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", host, path)
}
