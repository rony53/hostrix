// Package execx is the ONLY place in the code base allowed to start processes (enforced by lint).
// Commands are addressed by logical name from a compiled-in allowlist, resolved to absolute
// paths, run with an argv array (never a shell), a minimal environment and a timeout.
package execx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"
)

// allowed is the complete set of binaries the agent may execute.
var allowed = map[string]bool{
	"useradd": true, "userdel": true, "usermod": true, "groupadd": true, "groupdel": true,
	"getent": true, "pkill": true, "setquota": true, "systemctl": true,
	"apt-get": true, "dnf": true,
	"nginx": true, "setfacl": true, "php-fpm": true, "debconf-set-selections": true,
	// Phase 4
	"mariadb-dump": true, "mariadb-check": true, "pdnsutil": true, "pure-pw": true, "gpasswd": true,
	"sshd": true,
	// self-update: verify release signatures, start the updater outside the agent's sandbox
	"ssh-keygen": true, "systemd-run": true,
	// mail server setup
	"postconf": true, "postfix": true, "doveconf": true, "rspamadm": true, "sievec": true,
	// automatic replies (run by the reply program, not by the agent)
	"sendmail": true,
	// additional PHP versions
	"add-apt-repository": true, "update-alternatives": true, "dpkg": true,
	// server host name
	"hostnamectl": true,
	// intrusion guards
	"fail2ban-client": true, "cscli": true,
	// application logs
	"journalctl": true,
}

// versioned binaries such as php-fpm8.3 (Debian/Ubuntu multi-version PHP).
var rePHPFPM = regexp.MustCompile(`^php-fpm[0-9]\.[0-9]{1,2}$`)

func isAllowed(name string) bool { return allowed[name] || rePHPFPM.MatchString(name) }

var searchDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"}

// Cmd describes one invocation. Bin is a logical name from the allowlist, not a path.
type Cmd struct {
	Bin     string
	Args    []string
	Timeout time.Duration // default 30s
	Stdin   io.Reader     // optional (SQL, passwords, dumps): never put secrets on the command line
	Stdout  io.Writer     // optional: stream output (e.g. into a gzip writer) instead of buffering it
}

// Result of a finished process. A non-zero exit is reported in Code, not as an error.
type Result struct {
	Stdout string
	Stderr string
	Code   int
}

// Runner abstracts process execution so actions can be unit-tested with a fake.
type Runner interface {
	Run(ctx context.Context, c Cmd) (Result, error)
}

// ErrNotAllowed is returned for binaries outside the allowlist.
var ErrNotAllowed = errors.New("execx: binary not in allowlist")

type limitedBuf struct {
	bytes.Buffer
	max int
}

func (b *limitedBuf) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		p = p[:max(0, b.max-b.Len())]
	}
	b.Buffer.Write(p)
	return len(p), nil // swallow overflow silently; keep the process from blocking
}

// OS is the production Runner.
type OS struct{}

func resolve(name string) (string, error) {
	if !isAllowed(name) {
		return "", fmt.Errorf("%w: %q", ErrNotAllowed, name)
	}
	for _, d := range searchDirs {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("execx: %s not found on this system", name)
}

func (OS) Run(ctx context.Context, c Cmd) (Result, error) {
	path, err := resolve(c.Bin)
	if err != nil {
		return Result{}, err
	}
	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, c.Args...) //nolint:gosec // G204: the one audited runner; the binary comes from an allowlist
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"}
	cmd.WaitDelay = 2 * time.Second
	out, errb := &limitedBuf{max: 64 << 10}, &limitedBuf{max: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, errb
	if c.Stdout != nil {
		cmd.Stdout = c.Stdout
	}
	if c.Stdin != nil {
		cmd.Stdin = c.Stdin
	}
	err = cmd.Run()
	res := Result{Stdout: out.String(), Stderr: errb.String()}
	if err == nil {
		return res, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.Code = ee.ExitCode()
		return res, nil
	}
	if ctx.Err() != nil {
		return res, fmt.Errorf("execx: %s timed out", c.Bin)
	}
	return res, err
}
