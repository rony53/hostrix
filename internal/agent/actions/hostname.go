package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hostrix/hostrix/internal/dnsspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

// maxHostname is the longest host name the Linux kernel stores.
const maxHostname = 64

const cloudHostnameConf = `# Managed by Hostrix: keep the host name set in the panel across reboots.
preserve_hostname: true
manage_etc_hosts: false
`

func hostnameGet(_ context.Context, e *Env, _ json.RawMessage) (any, error) {
	b, err := os.ReadFile(filepath.Join(e.Paths.Root, "/etc/hostname"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return proto.Hostname{Name: strings.TrimSpace(string(b))}, nil
}

func hostnameSet(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.Hostname
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if n, err := dnsspec.ServerName(a.Name); err != nil || n != a.Name || len(a.Name) > maxHostname {
		return nil, fmt.Errorf("%w: use a full lower-case host name of at most %d characters, such as server.example.com", validate.ErrInvalid, maxHostname)
	}
	defer e.Locks.Lock("hostname")()
	// read first: nothing is changed on a server whose hosts file cannot be read
	hostsPath := filepath.Join(e.Paths.Root, "/etc/hosts")
	hosts, err := os.ReadFile(hostsPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if _, err := e.run(ctx, "hostnamectl", "set-hostname", a.Name); err != nil {
		return nil, err
	}
	if err := replaceSystemFile(hostsPath, hostsWith(string(hosts), a.Name)); err != nil {
		return nil, err
	}
	cloud := filepath.Join(e.Paths.Root, "/etc/cloud/cloud.cfg.d")
	if _, err := os.Stat(cloud); err == nil {
		if err := replaceSystemFile(filepath.Join(cloud, "99-hostrix-hostname.cfg"), cloudHostnameConf); err != nil {
			return nil, err
		}
	}
	return proto.ActionResult{}, nil
}

// hostsWith points the 127.0.1.1 line of a hosts file at name, adding the line if there is none.
func hostsWith(hosts, name string) string {
	short, _, _ := strings.Cut(name, ".")
	line := "127.0.1.1\t" + name + " " + short
	var lines []string
	if hosts != "" {
		lines = strings.Split(strings.TrimSuffix(hosts, "\n"), "\n")
	}
	address := func(a string) func(string) bool {
		return func(l string) bool { f := strings.Fields(l); return len(f) > 0 && f[0] == a }
	}
	if i := slices.IndexFunc(lines, address("127.0.1.1")); i >= 0 {
		lines[i] = line
	} else {
		lines = slices.Insert(lines, slices.IndexFunc(lines, address("127.0.0.1"))+1, line)
	}
	return strings.Join(lines, "\n") + "\n"
}

// replaceSystemFile atomically writes a world-readable configuration file. The mode is set
// explicitly because the agent's umask hides new files from everybody else.
func replaceSystemFile(path, body string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".hostrix-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.WriteString(body)
	if err = errors.Join(err, f.Chmod(0o644), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
