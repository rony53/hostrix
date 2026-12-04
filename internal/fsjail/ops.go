package fsjail

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/proto"
)

// openRead opens a regular file for reading without blocking on FIFOs/devices.
func (j *Jail) openRead(c string) (*os.File, fs.FileInfo, error) {
	f, err := j.root.OpenFile(c, os.O_RDONLY|nonblock, 0)
	if err != nil {
		return nil, nil, MapErr(err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, MapErr(err)
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, invalid("not a regular file")
	}
	return f, st, nil
}

// Read returns up to length bytes (<= MaxChunk) at offset.
func (j *Jail) Read(p string, offset, length int64) ([]byte, int64, bool, error) {
	c, err := Clean(p)
	if err != nil {
		return nil, 0, false, err
	}
	if length <= 0 || length > proto.MaxChunk {
		length = proto.MaxChunk
	}
	if offset < 0 {
		return nil, 0, false, invalid("negative offset")
	}
	f, st, err := j.openRead(c)
	if err != nil {
		return nil, 0, false, err
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, false, MapErr(err)
	}
	return buf[:n], st.Size(), offset+int64(n) >= st.Size(), nil
}

func (j *Jail) exists(c string) bool {
	_, err := j.root.Lstat(c)
	return err == nil
}

func tmpUploadName(dest, id string) string { return path.Join(path.Dir(dest), ".hx-upload-"+id) }

// Put writes one chunk of an upload to a temporary file next to dest.
func (j *Jail) Put(dest, id string, offset int64, data []byte, overwrite bool) error {
	c, err := mutable(dest)
	if err != nil {
		return err
	}
	if err := validID(id); err != nil {
		return err
	}
	if len(data) > proto.MaxChunk || offset < 0 || offset+int64(len(data)) > j.lim.MaxFile {
		return invalid("chunk too large or file exceeds the size limit")
	}
	if offset == 0 && !overwrite && j.exists(c) {
		return conflict("%s already exists", path.Base(c))
	}
	f, err := j.root.OpenFile(tmpUploadName(c, id), os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return MapErr(err)
	}
	defer func() { _ = f.Close() }()
	if offset == 0 {
		if err := f.Truncate(0); err != nil {
			return MapErr(err)
		}
	}
	if _, err := f.WriteAt(data, offset); err != nil {
		return MapErr(err)
	}
	return nil
}

// Commit atomically moves the finished upload into place, preserving the mode of a replaced file.
func (j *Jail) Commit(dest, id string, overwrite bool) error {
	c, err := mutable(dest)
	if err != nil {
		return err
	}
	if err := validID(id); err != nil {
		return err
	}
	tmp := tmpUploadName(c, id)
	if st, err := j.root.Lstat(c); err == nil {
		if !overwrite {
			return conflict("%s already exists", path.Base(c))
		}
		if !st.Mode().IsRegular() {
			return invalid("destination is not a regular file")
		}
		_ = j.root.Chmod(tmp, st.Mode().Perm())
	}
	return MapErr(j.root.Rename(tmp, c))
}

// Abort discards a partial upload.
func (j *Jail) Abort(dest, id string) error {
	c, err := mutable(dest)
	if err != nil {
		return err
	}
	if err := validID(id); err != nil {
		return err
	}
	if err := j.root.Remove(tmpUploadName(c, id)); err != nil && !os.IsNotExist(err) {
		return MapErr(err)
	}
	return nil
}

// Mkdir creates a directory (and parents when parents is true).
func (j *Jail) Mkdir(p string, parents bool) error {
	c, err := mutable(p)
	if err != nil {
		return err
	}
	if j.exists(c) {
		if parents {
			if st, err := j.root.Stat(c); err == nil && st.IsDir() {
				return nil
			}
		}
		return conflict("%s already exists", path.Base(c))
	}
	if parents {
		return MapErr(j.root.MkdirAll(c, 0o755))
	}
	return MapErr(j.root.Mkdir(c, 0o755))
}

// Touch creates an empty file.
func (j *Jail) Touch(p string) error {
	c, err := mutable(p)
	if err != nil {
		return err
	}
	f, err := j.root.OpenFile(c, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return MapErr(err)
	}
	return f.Close()
}

// Move renames within the jail.
func (j *Jail) Move(src, dst string, overwrite bool) error {
	s, err := mutable(src)
	if err != nil {
		return err
	}
	d, err := mutable(dst)
	if err != nil {
		return err
	}
	if s == d {
		return nil
	}
	if strings.HasPrefix(d, s+"/") {
		return invalid("cannot move a directory into itself")
	}
	if _, err := j.root.Lstat(s); err != nil {
		return MapErr(err)
	}
	if st, err := j.root.Lstat(d); err == nil {
		if !overwrite {
			return conflict("%s already exists", path.Base(d))
		}
		if st.IsDir() {
			return conflict("refusing to replace a directory")
		}
	}
	return MapErr(j.root.Rename(s, d))
}

// Chmod sets permission bits (no setuid/setgid/sticky).
func (j *Jail) Chmod(p string, mode uint32) error {
	c, err := mutable(p)
	if err != nil {
		return err
	}
	if mode&^0o777 != 0 {
		return invalid("only permission bits 000-777 are allowed")
	}
	return MapErr(j.root.Chmod(c, fs.FileMode(mode)))
}

type trashMeta struct {
	Original string `json:"original"`
	Deleted  int64  `json:"deleted"`
	Type     string `json:"type"`
	Size     int64  `json:"size"`
}

func randID(n int) string {
	const a = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = a[rand.IntN(len(a))] //nolint:gosec // G404: a unique file name suffix, not a secret
	}
	return string(b)
}

// Delete moves a path to the trash, or removes it permanently.
func (j *Jail) Delete(p string, permanent bool) error {
	c, err := Clean(p)
	if err != nil {
		return err
	}
	if c == "." || c == trashDir {
		return invalid("cannot delete the home directory or the trash")
	}
	st, err := j.root.Lstat(c)
	if err != nil {
		return MapErr(err)
	}
	if permanent || inTrash(c) {
		return MapErr(j.root.RemoveAll(c))
	}
	tid := formatTrashID()
	dir := path.Join(trashDir, tid)
	if err := j.root.MkdirAll(dir, 0o700); err != nil {
		return MapErr(err)
	}
	if err := j.root.Rename(c, path.Join(dir, "data")); err != nil {
		_ = j.root.RemoveAll(dir)
		return MapErr(err)
	}
	e := entryOf(path.Base(c), st, "")
	meta, _ := json.Marshal(trashMeta{Original: c, Deleted: time.Now().Unix(), Type: e.Type, Size: e.Size})
	if err := j.root.WriteFile(path.Join(dir, "meta.json"), meta, 0o600); err != nil {
		_ = j.root.Rename(path.Join(dir, "data"), c) // undo: never lose the item
		_ = j.root.RemoveAll(dir)
		return MapErr(err)
	}
	return nil
}

// formatTrashID: microsecond timestamp (sortable) + random suffix, matching reTrashID.
func formatTrashID() string {
	return strconv.FormatInt(time.Now().UnixMicro(), 10) + "-" + randID(6)
}

// ListTrash returns trashed items, newest first.
func (j *Jail) ListTrash() ([]proto.TrashItem, error) {
	f, err := j.root.Open(trashDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, MapErr(err)
	}
	defer func() { _ = f.Close() }()
	des, _ := f.ReadDir(-1)
	var out []proto.TrashItem
	for _, de := range des {
		if !reTrashID.MatchString(de.Name()) {
			continue
		}
		b, err := j.root.ReadFile(path.Join(trashDir, de.Name(), "meta.json"))
		if err != nil {
			continue
		}
		var m trashMeta
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		out = append(out, proto.TrashItem{ID: de.Name(), Original: m.Original, Deleted: m.Deleted, Size: m.Size, Type: m.Type})
	}
	sortTrash(out)
	return out, nil
}

func sortTrash(t []proto.TrashItem) {
	for i := 1; i < len(t); i++ {
		for k := i; k > 0 && t[k].Deleted > t[k-1].Deleted; k-- {
			t[k], t[k-1] = t[k-1], t[k]
		}
	}
}

// RestoreTrash moves an item back to its original location (never overwrites).
func (j *Jail) RestoreTrash(id string) error {
	if !reTrashID.MatchString(id) {
		return invalid("bad trash id")
	}
	dir := path.Join(trashDir, id)
	b, err := j.root.ReadFile(path.Join(dir, "meta.json"))
	if err != nil {
		return MapErr(err)
	}
	var m trashMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return invalid("corrupt trash entry")
	}
	orig, err := mutable(m.Original)
	if err != nil {
		return err
	}
	if j.exists(orig) {
		return conflict("%s already exists; move or rename it first", orig)
	}
	if parent := path.Dir(orig); parent != "." {
		if err := j.root.MkdirAll(parent, 0o755); err != nil {
			return MapErr(err)
		}
	}
	if err := j.root.Rename(path.Join(dir, "data"), orig); err != nil {
		return MapErr(err)
	}
	return MapErr(j.root.RemoveAll(dir))
}

// EmptyTrash permanently removes everything in the trash.
func (j *Jail) EmptyTrash() error {
	if err := j.root.RemoveAll(trashDir); err != nil {
		return MapErr(err)
	}
	return nil
}

var _ = io.EOF
