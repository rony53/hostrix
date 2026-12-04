// Package fsjail implements the file-manager operations on top of os.Root, which makes the
// kernel enforce that no path (including via symlinks, "..", or races) leaves the tenant's home.
// It is used ONLY inside the tenant-uid helper process, never by root code.
package fsjail

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/hostrix/hostrix/internal/proto"
)

// Error carries a stable code the API maps to HTTP statuses.
type Error struct{ Code, Msg string }

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

func invalid(format string, a ...any) error  { return &Error{"invalid", fmt.Sprintf(format, a...)} }
func conflict(format string, a ...any) error { return &Error{"conflict", fmt.Sprintf(format, a...)} }

// MapErr converts OS errors into *Error.
func MapErr(err error) error {
	if err == nil {
		return nil
	}
	var je *Error
	if errors.As(err, &je) {
		return je
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return &Error{"not_found", "no such file or directory"}
	case errors.Is(err, fs.ErrExist):
		return &Error{"conflict", "already exists"}
	case errors.Is(err, fs.ErrPermission):
		return &Error{"forbidden", "permission denied"}
	case strings.Contains(err.Error(), "path escapes"):
		return &Error{"forbidden", "path leaves the home directory"}
	case strings.Contains(err.Error(), "not a directory"):
		return &Error{"invalid", "not a directory"}
	case strings.Contains(err.Error(), "is a directory"):
		return &Error{"invalid", "is a directory"}
	case strings.Contains(err.Error(), "quota exceeded"), strings.Contains(err.Error(), "no space left"):
		return &Error{"conflict", "disk quota exceeded"}
	}
	return &Error{"internal", err.Error()}
}

type Limits struct {
	MaxFile         int64 // largest single file written by upload
	MaxExtractBytes int64
	MaxEntries      int64
	MaxCopyBytes    int64
}

func DefaultLimits() Limits {
	return Limits{MaxFile: 10 << 30, MaxExtractBytes: 8 << 30, MaxEntries: 200000, MaxCopyBytes: 20 << 30}
}

const trashDir = ".trash"

type Jail struct {
	root *os.Root
	lim  Limits
}

// Open jails operations to home.
func Open(home string, lim Limits) (*Jail, error) {
	r, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	return &Jail{root: r, lim: lim}, nil
}

func (j *Jail) Close() error { return j.root.Close() }

// Clean validates a user-supplied path and returns it relative to the jail ("." = home).
// ".." segments are rejected outright rather than silently clamped.
func Clean(p string) (string, error) {
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return ".", nil
	}
	if len(p) > 4096 {
		return "", invalid("path too long")
	}
	for _, r := range p {
		if r == 0 || r < 0x20 || r == 0x7f {
			return "", invalid("control characters in path")
		}
	}
	if strings.Contains(p, `\`) {
		return "", invalid("backslash not allowed in path")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", invalid("'..' not allowed in path")
		}
	}
	return path.Clean(p), nil
}

func inTrash(p string) bool { return p == trashDir || strings.HasPrefix(p, trashDir+"/") }

// mutable cleans p and refuses the trash area and the root itself.
func mutable(p string) (string, error) {
	c, err := Clean(p)
	if err != nil {
		return "", err
	}
	if c == "." {
		return "", invalid("cannot modify the home directory itself")
	}
	if inTrash(c) {
		return "", invalid("the trash is managed with trash operations")
	}
	return c, nil
}

func entryOf(name string, fi fs.FileInfo, target string) proto.FSEntry {
	e := proto.FSEntry{Name: name, Size: fi.Size(), Mode: uint32(fi.Mode().Perm()), MTime: fi.ModTime().Unix(), Target: target}
	switch {
	case fi.IsDir():
		e.Type, e.Size = "dir", 0
	case fi.Mode()&fs.ModeSymlink != 0:
		e.Type = "link"
	case fi.Mode().IsRegular():
		e.Type = "file"
	default:
		e.Type = "other"
	}
	return e
}

// Stat describes a path without following a final symlink.
func (j *Jail) Stat(p string) (*proto.FSEntry, error) {
	c, err := Clean(p)
	if err != nil {
		return nil, err
	}
	fi, err := j.root.Lstat(c)
	if err != nil {
		return nil, MapErr(err)
	}
	target := ""
	if fi.Mode()&fs.ModeSymlink != 0 {
		target, _ = j.root.Readlink(c)
	}
	e := entryOf(path.Base(c), fi, target)
	return &e, nil
}

// List returns a page of a directory (dirs first, then names case-insensitively) and the total count.
func (j *Jail) List(p string, offset, limit int64) ([]proto.FSEntry, int64, error) {
	c, err := Clean(p)
	if err != nil {
		return nil, 0, err
	}
	f, err := j.root.Open(c)
	if err != nil {
		return nil, 0, MapErr(err)
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.IsDir() {
		return nil, 0, invalid("not a directory")
	}
	des, err := f.ReadDir(-1)
	if err != nil {
		return nil, 0, MapErr(err)
	}
	out := make([]proto.FSEntry, 0, len(des))
	for _, de := range des {
		name := de.Name()
		if c == "." && name == trashDir {
			continue // the trash has its own view
		}
		fi, err := j.root.Lstat(path.Join(c, name))
		if err != nil {
			continue // vanished between ReadDir and Lstat
		}
		target := ""
		if fi.Mode()&fs.ModeSymlink != 0 {
			target, _ = j.root.Readlink(path.Join(c, name))
		}
		out = append(out, entryOf(name, fi, target))
	}
	sort.Slice(out, func(a, b int) bool {
		da, db := out[a].Type == "dir", out[b].Type == "dir"
		if da != db {
			return da
		}
		return strings.ToLower(out[a].Name) < strings.ToLower(out[b].Name)
	})
	total := int64(len(out))
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	if offset < 0 || offset > total {
		offset = total
	}
	end := min(offset+limit, total)
	return out[offset:end], total, nil
}

var reID = regexp.MustCompile(`^[A-Za-z0-9]{8,32}$`)
var reTrashID = regexp.MustCompile(`^[0-9]+-[a-z0-9]{6}$`)

func validID(id string) error {
	if !reID.MatchString(id) {
		return invalid("upload_id must be 8-32 alphanumeric characters")
	}
	return nil
}
