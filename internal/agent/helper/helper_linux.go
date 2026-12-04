//go:build linux

// Package helper is the body of `hostrix-agent helper`: it runs as the TENANT's uid (never root),
// reads one JSON request on stdin and executes it inside the tenant's home using fsjail.
package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"syscall"

	"github.com/hostrix/hostrix/internal/fsjail"
	"github.com/hostrix/hostrix/internal/proto"
)

var reHome = regexp.MustCompile(`^/home/[a-z][a-z0-9]{2,23}$`)

const maxIn = 2 << 20

func reply(o proto.HelperOut) int {
	_ = json.NewEncoder(os.Stdout).Encode(o)
	return 0
}

func fail(code, msg string) int { return reply(proto.HelperOut{OK: false, Code: code, Message: msg}) }

// Main returns the process exit code.
func Main() (rc int) {
	defer func() {
		if r := recover(); r != nil {
			rc = fail("internal", fmt.Sprint("helper panic: ", r))
		}
	}()
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		return fail("internal", "helper must not run as root")
	}
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0})
	syscall.Umask(0o022)

	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxIn+1))
	if err != nil || len(raw) > maxIn {
		return fail("invalid", "request too large")
	}
	var in proto.HelperIn
	if err := json.Unmarshal(raw, &in); err != nil {
		return fail("invalid", "malformed request")
	}
	if !reHome.MatchString(in.Home) {
		return fail("invalid", "bad home path")
	}
	// Defense in depth: only operate in a directory this very uid owns.
	var st syscall.Stat_t
	if err := syscall.Stat(in.Home, &st); err != nil || int(st.Uid) != os.Getuid() {
		return fail("forbidden", "home directory is not owned by the calling user")
	}
	j, err := fsjail.Open(in.Home, fsjail.DefaultLimits())
	if err != nil {
		return fail("internal", err.Error())
	}
	defer func() { _ = j.Close() }()
	resp, err := j.Do(&in.Req)
	if err != nil {
		var je *fsjail.Error
		if !errors.As(fsjail.MapErr(err), &je) { // MapErr always yields a *fsjail.Error
			return fail("internal", err.Error())
		}
		return fail(je.Code, je.Msg)
	}
	return reply(proto.HelperOut{OK: true, Resp: resp})
}
