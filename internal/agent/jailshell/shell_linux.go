//go:build linux

// Package jailshell is the forced command for SSH users that have "jailed shell" access
// (`hostrix-agent shell`, started by sshd as the user, never as root). It re-executes the session
// inside a bubblewrap sandbox: read-only system directories, a private /tmp, /proc and /dev, and
// only the user's own home directory writable. Other tenants' homes and root-owned configuration
// do not exist inside the sandbox.
package jailshell

import (
	"fmt"
	"os"
	"os/user"
	"strings"
	"syscall"
)

const (
	bwrap      = "/usr/bin/bwrap"
	sftpServer = "/usr/lib/openssh/sftp-server"
)

// roBinds are mounted read-only when present on the host.
var roBinds = []string{"/usr", "/etc/ld.so.cache", "/etc/alternatives", "/etc/ssl", "/etc/ca-certificates", "/etc/resolv.conf",
	"/etc/hosts", "/etc/nsswitch.conf", "/etc/localtime", "/etc/php", "/etc/bash.bashrc", "/etc/profile", "/etc/terminfo", "/lib/terminfo"}

var symlinks = [][2]string{{"usr/bin", "/bin"}, {"usr/sbin", "/sbin"}, {"usr/lib", "/lib"}, {"usr/lib64", "/lib64"}, {"usr/lib32", "/lib32"}}

// Args builds the bubblewrap command line for a user (exported for tests).
func Args(home, username string, cmd []string, term string, exists func(string) bool) []string {
	a := []string{bwrap, "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try",
		"--hostname", "hostrix", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run"}
	for _, p := range roBinds {
		if exists(p) {
			a = append(a, "--ro-bind", p, p)
		}
	}
	for _, l := range symlinks {
		a = append(a, "--symlink", l[0], l[1])
	}
	a = append(a, "--bind", home, home, "--chdir", home,
		"--clearenv", "--setenv", "HOME", home, "--setenv", "USER", username, "--setenv", "LOGNAME", username,
		"--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin", "--setenv", "SHELL", "/bin/bash", "--setenv", "LANG", "C.UTF-8")
	if term != "" {
		a = append(a, "--setenv", "TERM", term)
	}
	a = append(a, "--")
	return append(a, cmd...)
}

// Main is the entry point; it only returns on failure.
func Main() int {
	u, err := user.Current()
	if err != nil || u.Uid == "0" {
		fmt.Fprintln(os.Stderr, "jailed shell must run as the account user")
		return 1
	}
	home := "/home/" + u.Username
	if st, err := os.Stat(home); err != nil || !st.IsDir() {
		fmt.Fprintln(os.Stderr, "home directory missing")
		return 1
	}
	var cmd []string
	switch oc := os.Getenv("SSH_ORIGINAL_COMMAND"); {
	case oc == "":
		cmd = []string{"/bin/bash", "-l"}
	case oc == "internal-sftp" || strings.HasSuffix(oc, "sftp-server"):
		cmd = []string{sftpServer, "-u", "022"} // sftp for shell users runs in the same sandbox
	default:
		cmd = []string{"/bin/bash", "-lc", oc}
	}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	args := Args(home, u.Username, cmd, os.Getenv("TERM"), exists)
	if err := syscall.Exec(bwrap, args, []string{"PATH=/usr/bin:/bin"}); err != nil { //nolint:gosec // G204: starting the sandbox is the purpose of the jailed shell
		fmt.Fprintln(os.Stderr, "cannot start the sandbox:", err)
	}
	return 1
}
