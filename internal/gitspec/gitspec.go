// Package gitspec validates Git deployments (shared by the API and the agent).
package gitspec

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/hostrix/hostrix/internal/validate"
	"github.com/hostrix/hostrix/internal/webspec"
)

// Only HTTPS and SSH remotes, without a password in the URL. Other transports are refused:
// git's "ext::" runs commands and "file://" reads the server's disk.
var (
	reHTTPS  = regexp.MustCompile(`^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?/[A-Za-z0-9._~/-]+$`)
	reSSH    = regexp.MustCompile(`^ssh://([a-z_][a-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?/[A-Za-z0-9._~/-]+$`)
	reSCP    = regexp.MustCompile(`^[a-z_][a-z0-9_.-]*@[A-Za-z0-9][A-Za-z0-9.-]*:[A-Za-z0-9._~][A-Za-z0-9._~/-]*$`)
	reBranch = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,100}$`)
)

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", validate.ErrInvalid, fmt.Sprintf(format, a...))
}

// Repo checks a remote URL.
func Repo(s string) error {
	if len(s) > 300 || (!reHTTPS.MatchString(s) && !reSSH.MatchString(s) && !reSCP.MatchString(s)) {
		return bad("repository must look like https://host/owner/repo.git or git@host:owner/repo.git (without a password)")
	}
	return nil
}

// Branch checks a branch name.
func Branch(s string) error {
	if !reBranch.MatchString(s) || strings.Contains(s, "..") || strings.Contains(s, "//") || strings.HasSuffix(s, "/") || strings.HasSuffix(s, ".lock") {
		return bad("invalid branch name")
	}
	return nil
}

// Dir is the folder the repository is checked out into, relative to the home.
func Dir(s string) (string, error) {
	d, err := webspec.ValidateRelDir("target folder", s)
	if err != nil {
		return "", err
	}
	for _, part := range strings.Split(d, "/") {
		if part == "" || strings.HasPrefix(part, ".") {
			return "", bad("choose a folder inside your home that is not hidden (not the home itself)")
		}
	}
	return d, nil
}
