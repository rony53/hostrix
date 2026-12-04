package api

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestPlainHTTPOnAPanelPortIsSentToHTTPS(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "panel.crt"), filepath.Join(dir, "panel.key")
	writePair(t, crt, key, time.Hour, "sv1.example.com")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: 2 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "panel "+r.Proto)
	})}
	go func() { _ = srv.ServeTLS(redirectPlainHTTP(ln), crt, key) }()
	defer func() { _ = srv.Close() }()
	addr := ln.Addr().String()
	_, port, _ := net.SplitHostPort(addr)

	client := &http.Client{Timeout: 5 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, tc := range []struct{ host, path, want string }{
		{"sv1.example.com:2083", "/", "https://sv1.example.com:2083/"},
		{"sv1.example.com:2083", "/login?x=1&y=%2F", "https://sv1.example.com:2083/login?x=1&y=%2F"},
		{"sv1.example.com", "/a", "https://sv1.example.com:" + port + "/a"},
		{"[2001:db8::1]:2087", "/", "https://[2001:db8::1]:2087/"},
		{"sv1.example.com:2083", "//evil.example/x", "https://sv1.example.com:2083//evil.example/x"},
	} {
		req, _ := http.NewRequest("GET", "http://"+addr+tc.path, nil)
		req.Host = tc.host
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.host, tc.path, err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusTemporaryRedirect || res.Header.Get("Location") != tc.want {
			t.Errorf("%s %s: %d %q, want %q", tc.host, tc.path, res.StatusCode, res.Header.Get("Location"), tc.want)
		}
	}
	res, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(body) != "panel HTTP/2.0" {
		t.Errorf("https: %q", body)
	}
	// neither TLS nor HTTP: closed, nothing sent back
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write([]byte("nonsense\r\n\r\n"))
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Errorf("junk answered: %q", b)
	}
}
