// hostrixctl is the command-line client. Remote commands use the REST API with a bearer token;
// `local` subcommands run on the server as root for recovery and diagnostics.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/version"
)

const usage = `hostrixctl - Hostrix command-line client

Environment:  HOSTRIX_URL (default https://127.0.0.1:2087)   HOSTRIX_TOKEN (API token, hx_...)

Remote commands (need a token):
  accounts list
  accounts create --username U --email E --package ID --domain NAME --password-stdin
  accounts create --username U --email E --role reseller --password-stdin
  accounts suspend ID [--reason TEXT]
  accounts unsuspend ID
  accounts delete ID
  packages list
  server services

Local commands (run as root on the server):
  local reset-admin [--user admin] [--disable-2fa]
  local doctor

Global flags (before the command):
  --ca-file PATH   trust this certificate (e.g. /etc/hostrix/tls/panel.crt for the self-signed panel cert;
                   env HOSTRIX_CA_FILE). TLS verification is never disabled.
  hostrixctl version
`

func main() {
	caFile := os.Getenv("HOSTRIX_CA_FILE")
	args := os.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		switch {
		case args[0] == "--ca-file" && len(args) > 1:
			caFile = args[1]
			args = args[1:]
		default:
			fatal("unknown global flag " + args[0])
		}
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Print(usage)
		os.Exit(2)
	}
	var err error
	switch args[0] {
	case "version":
		fmt.Println(version.String())
	case "local":
		err = runLocal(args[1:])
	case "accounts", "packages", "server":
		err = runRemote(args, caFile)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
	if err != nil {
		fatal(err.Error())
	}
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "error:", msg)
	os.Exit(1)
}

// ---- remote ----

type client struct {
	base, token string
	http        *http.Client
}

func newClient(caFile string) (*client, error) {
	tok := os.Getenv("HOSTRIX_TOKEN")
	if tok == "" {
		return nil, fmt.Errorf("HOSTRIX_TOKEN is not set (create a token in the panel: Profile > API tokens)")
	}
	base := strings.TrimRight(os.Getenv("HOSTRIX_URL"), "/")
	if base == "" {
		base = "https://127.0.0.1:2087"
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" { // pin the panel's own (self-signed) certificate instead of disabling verification
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("%s contains no PEM certificate", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg}
	return &client{base: base, token: tok, http: &http.Client{Timeout: 150 * time.Second, Transport: tr}}, nil
}

func (c *client) do(method, path string, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, c.base+path, rd) //nolint:gosec // G704: the panel address is chosen by whoever runs the CLI
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req) //nolint:gosec // G704: the panel address is chosen by whoever runs the CLI
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 400 {
		var p struct{ Title, Detail string }
		_ = json.Unmarshal(out, &p)
		return nil, fmt.Errorf("%s: %s (HTTP %d)", p.Title, p.Detail, resp.StatusCode)
	}
	return out, nil
}

func pretty(b []byte) {
	var buf bytes.Buffer
	if json.Indent(&buf, b, "", "  ") == nil {
		fmt.Println(buf.String())
		return
	}
	fmt.Println(string(b))
}

func runRemote(args []string, caFile string) error {
	c, err := newClient(caFile)
	if err != nil {
		return err
	}
	var out []byte
	switch {
	case len(args) >= 2 && args[0] == "accounts" && args[1] == "list":
		out, err = c.do("GET", "/api/v1/accounts", nil)
	case len(args) >= 2 && args[0] == "accounts" && args[1] == "create":
		fs := flag.NewFlagSet("create", flag.ContinueOnError)
		user := fs.String("username", "", "")
		email := fs.String("email", "", "")
		pkg := fs.Int64("package", 0, "")
		role := fs.String("role", "user", "")
		domain := fs.String("domain", "", "") // the primary domain; required for role user
		stdin := fs.Bool("password-stdin", false, "read the password from stdin")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		if !*stdin {
			return fmt.Errorf("--password-stdin is required (passwords are never accepted on the command line)")
		}
		pw, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		body := map[string]any{"username": *user, "email": *email, "password": strings.TrimRight(pw, "\r\n"), "role": *role}
		if *pkg > 0 {
			body["package_id"] = *pkg
		}
		if *domain != "" {
			body["domain"] = *domain
		}
		out, err = c.do("POST", "/api/v1/accounts", body)
	case len(args) >= 3 && args[0] == "accounts" && args[1] == "suspend":
		fs := flag.NewFlagSet("suspend", flag.ContinueOnError)
		reason := fs.String("reason", "", "")
		if err := fs.Parse(args[3:]); err != nil {
			return err
		}
		out, err = c.do("POST", "/api/v1/accounts/"+args[2]+"/suspend", map[string]string{"reason": *reason})
	case len(args) >= 3 && args[0] == "accounts" && args[1] == "unsuspend":
		out, err = c.do("POST", "/api/v1/accounts/"+args[2]+"/unsuspend", nil)
	case len(args) >= 3 && args[0] == "accounts" && args[1] == "delete":
		out, err = c.do("DELETE", "/api/v1/accounts/"+args[2], nil)
		if err == nil {
			fmt.Println("deleted")
			return nil
		}
	case len(args) >= 2 && args[0] == "packages" && args[1] == "list":
		out, err = c.do("GET", "/api/v1/packages", nil)
	case len(args) >= 2 && args[0] == "server" && args[1] == "services":
		out, err = c.do("GET", "/api/v1/server/services", nil)
	default:
		fmt.Print(usage)
		return fmt.Errorf("unknown command")
	}
	if err != nil {
		return err
	}
	pretty(out)
	return nil
}
