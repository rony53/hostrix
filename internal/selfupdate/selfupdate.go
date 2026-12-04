// Package selfupdate holds the rules for updating an installed panel from a signed release:
// version ordering, the release manifest, the embedded release key and safe unpacking.
//
// Trust model: a release is accepted only if release.json carries a valid OpenSSH signature
// (namespace SignNamespace) from a key listed in release_signers, which is compiled into the
// installed binary. The manifest pins the tarball's SHA-256 and the version, and only a newer
// version is ever installed, so neither the download server nor an old release can be abused.
package selfupdate

import (
	"archive/tar"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	DefaultBaseURL = "https://github.com/rony53/hostrix/releases"
	Asset          = "hostrix-linux-amd64.tar.gz"
	ManifestName   = "release.json"
	SignatureName  = "release.json.sig"
	SignIdentity   = "releases@hostrix"
	SignNamespace  = "hostrix-release"

	MaxManifest = 64 << 10
	MaxAsset    = 200 << 20
	maxBinary   = 150 << 20
)

// Binaries are the only files a release may contain.
var Binaries = []string{"hostrix-api", "hostrix-agent", "hostrixctl"}

//go:embed release_signers
var embeddedSigners string

// Signers returns the compiled-in OpenSSH allowed_signers file.
func Signers() string { return embeddedSigners }

// Configured reports whether s lists at least one release key.
func Configured(s string) bool {
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") && strings.Contains(l, "ssh-ed25519 ") {
			return true
		}
	}
	return false
}

// Manifest is the signed description of one release.
type Manifest struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Notes   string `json:"notes"`
}

var (
	reRelease = regexp.MustCompile(`^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$`)
	reCurrent = regexp.MustCompile(`^([0-9]{1,5})\.([0-9]{1,5})\.([0-9]{1,5})(-[0-9A-Za-z.-]+)?$`)
	reSHA     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ParseManifest validates a manifest whose signature has already been verified.
func ParseManifest(b []byte) (Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("release manifest: %w", err)
	}
	if !reRelease.MatchString(m.Version) {
		return m, errors.New("release manifest: invalid version")
	}
	if !reSHA.MatchString(m.SHA256) {
		return m, errors.New("release manifest: invalid sha256")
	}
	if m.Size <= 0 || m.Size > MaxAsset {
		return m, errors.New("release manifest: invalid size")
	}
	if len(m.Notes) > 4000 {
		m.Notes = m.Notes[:4000]
	}
	return m, nil
}

// Newer reports whether release is strictly newer than current. A pre-release build such as
// 0.3.0-dev counts as older than the 0.3.0 release.
func Newer(release, current string) bool {
	r, c := reCurrent.FindStringSubmatch(release), reCurrent.FindStringSubmatch(current)
	if r == nil || c == nil || r[4] != "" {
		return false
	}
	for i := 1; i <= 3; i++ {
		a, _ := strconv.Atoi(r[i])
		b, _ := strconv.Atoi(c[i])
		if a != b {
			return a > b
		}
	}
	return c[4] != ""
}

// Extract unpacks a release tarball into dir. It accepts exactly the three expected binaries
// as regular files at the top level; anything else rejects the whole archive.
func Extract(r io.Reader, dir string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("release archive: %w", err)
	}
	defer func() { _ = gz.Close() }()
	want := map[string]bool{}
	for _, n := range Binaries {
		want[n] = true
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("release archive: %w", err)
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir && (name == "" || name == ".") {
			continue
		}
		if h.Typeflag != tar.TypeReg || !want[name] {
			return fmt.Errorf("release archive: unexpected entry %q", h.Name)
		}
		if h.Size <= 0 || h.Size > maxBinary {
			return fmt.Errorf("release archive: %s has an invalid size", name)
		}
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755) //nolint:gosec // G302: program binaries must be executable
		if err != nil {
			return err
		}
		_, err = io.CopyN(f, tr, h.Size)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		delete(want, name)
	}
	if len(want) != 0 {
		return errors.New("release archive: a binary is missing")
	}
	return nil
}

// Status is written by the updater and read by the agent.
type Status struct {
	State   string `json:"state"` // running | success | failed
	From    string `json:"from"`
	To      string `json:"to"`
	Message string `json:"message"`
	Time    string `json:"time"`
}

// WriteStatus replaces the status file atomically.
func WriteStatus(path string, s Status) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadStatus returns nil when no update has run yet.
func ReadStatus(path string) *Status {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var s Status
	if json.Unmarshal(b, &s) != nil {
		return nil
	}
	return &s
}
