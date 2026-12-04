//go:build linux

package execx

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// RunAsUser re-executes the agent binary in "helper" mode under the tenant's uid/gid with no
// supplementary groups and an empty environment. The child never has root privileges, so a bug
// in file handling cannot reach other tenants or root-owned files (security-model R3).
// stdin carries the JSON request; stdout (at most maxOut bytes) the JSON reply.
func RunAsUser(ctx context.Context, uid, gid uint32, stdin []byte, timeout time.Duration, maxOut int64) ([]byte, string, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, "", err
	}
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "helper") //nolint:gosec // G204: re-runs our own executable
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}},
		Setpgid:    true,
		Pdeathsig:  syscall.SIGKILL,
	}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) } // kill the whole group
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = bytes.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout = &limitWriter{w: &out, max: maxOut}
	var stderr limitedBuf
	stderr.max = 8 << 10
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, stderr.String(), fmt.Errorf("file operation timed out")
		}
		return out.Bytes(), stderr.String(), err
	}
	return out.Bytes(), stderr.String(), nil
}

type limitWriter struct {
	w   io.Writer
	max int64
	n   int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.n+int64(len(p)) > l.max {
		return 0, fmt.Errorf("helper output exceeds %d bytes", l.max)
	}
	l.n += int64(len(p))
	return l.w.Write(p)
}
