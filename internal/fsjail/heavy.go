package fsjail

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/hostrix/hostrix/internal/proto"
)

// budget tracks entry/byte counters so no single operation can run away.
type budget struct {
	entries, bytes       int64
	maxEntries, maxBytes int64
	skipped              int64
}

func (b *budget) addEntry() error {
	b.entries++
	if b.entries > b.maxEntries {
		return invalid("too many entries (limit %d)", b.maxEntries)
	}
	return nil
}

func (b *budget) addBytes(n int64) error {
	b.bytes += n
	if b.bytes > b.maxBytes {
		return invalid("size limit exceeded (%d bytes)", b.maxBytes)
	}
	return nil
}

func perm(fi fs.FileInfo) fs.FileMode {
	if fi.IsDir() {
		return fi.Mode().Perm() | 0o700
	}
	return fi.Mode().Perm()
}

// Copy duplicates a file or directory tree. Symlinks and special files are skipped, not followed.
func (j *Jail) Copy(src, dst string, overwrite bool) (skipped int64, err error) {
	s, err := Clean(src)
	if err != nil {
		return 0, err
	}
	d, err := mutable(dst)
	if err != nil {
		return 0, err
	}
	if s == "." {
		return 0, invalid("cannot copy the home directory")
	}
	if s == d || strings.HasPrefix(d, s+"/") {
		return 0, invalid("cannot copy a directory into itself")
	}
	if !overwrite && j.exists(d) {
		return 0, conflict("%s already exists", path.Base(d))
	}
	b := &budget{maxEntries: j.lim.MaxEntries, maxBytes: j.lim.MaxCopyBytes}
	err = j.copyTree(s, d, overwrite, b)
	return b.skipped, err
}

func (j *Jail) copyTree(s, d string, overwrite bool, b *budget) error {
	if err := b.addEntry(); err != nil {
		return err
	}
	fi, err := j.root.Lstat(s)
	if err != nil {
		return MapErr(err)
	}
	switch {
	case fi.IsDir():
		if err := j.root.Mkdir(d, perm(fi)); err != nil && (!overwrite || !os.IsExist(err)) {
			return MapErr(err)
		}
		f, err := j.root.Open(s)
		if err != nil {
			return MapErr(err)
		}
		des, err := f.ReadDir(-1)
		_ = f.Close()
		if err != nil {
			return MapErr(err)
		}
		for _, de := range des {
			if s == "." && de.Name() == trashDir {
				continue
			}
			if err := j.copyTree(path.Join(s, de.Name()), path.Join(d, de.Name()), overwrite, b); err != nil {
				return err
			}
		}
		return nil
	case fi.Mode().IsRegular():
		in, _, err := j.openRead(s)
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()
		flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
		if overwrite {
			flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
		}
		out, err := j.root.OpenFile(d, flags, perm(fi))
		if err != nil {
			return MapErr(err)
		}
		defer func() { _ = out.Close() }()
		n, err := io.Copy(out, in)
		if err != nil {
			return MapErr(err)
		}
		return b.addBytes(n)
	default:
		b.skipped++
		return nil
	}
}

// ---- archives ----

func archiveFormat(f string) (string, error) {
	switch f {
	case "zip", "tar.gz":
		return f, nil
	}
	return "", invalid("format must be zip or tar.gz")
}

type archiveWriter interface {
	addDir(name string, fi fs.FileInfo) error
	addFile(name string, fi fs.FileInfo, r io.Reader) error
	close() error
}

type zipW struct{ w *zip.Writer }

func (z zipW) addDir(name string, fi fs.FileInfo) error {
	h, _ := zip.FileInfoHeader(fi)
	h.Name = name + "/"
	h.Method = zip.Store
	_, err := z.w.CreateHeader(h)
	return err
}
func (z zipW) addFile(name string, fi fs.FileInfo, r io.Reader) error {
	h, _ := zip.FileInfoHeader(fi)
	h.Name, h.Method = name, zip.Deflate
	w, err := z.w.CreateHeader(h)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, r)
	return err
}
func (z zipW) close() error { return z.w.Close() }

type tarW struct {
	t *tar.Writer
	g *gzip.Writer
}

func (t tarW) addDir(name string, fi fs.FileInfo) error {
	h, _ := tar.FileInfoHeader(fi, "")
	h.Name = name + "/"
	return t.t.WriteHeader(h)
}
func (t tarW) addFile(name string, fi fs.FileInfo, r io.Reader) error {
	h, _ := tar.FileInfoHeader(fi, "")
	h.Name = name
	if err := t.t.WriteHeader(h); err != nil {
		return err
	}
	_, err := io.CopyN(t.t, r, h.Size) // exact size: a file growing mid-archive cannot corrupt the stream
	return err
}
func (t tarW) close() error {
	if err := t.t.Close(); err != nil {
		return err
	}
	return t.g.Close()
}

// Archive packs paths into dest (zip or tar.gz). Symlinks are skipped.
func (j *Jail) Archive(paths []string, dest, format string, overwrite bool) (int64, error) {
	format, err := archiveFormat(format)
	if err != nil {
		return 0, err
	}
	d, err := mutable(dest)
	if err != nil {
		return 0, err
	}
	if len(paths) == 0 {
		return 0, invalid("nothing to archive")
	}
	if !overwrite && j.exists(d) {
		return 0, conflict("%s already exists", path.Base(d))
	}
	srcs := make([]string, 0, len(paths))
	for _, p := range paths {
		c, err := Clean(p)
		if err != nil {
			return 0, err
		}
		if c == "." {
			return 0, invalid("archive individual items, not the whole home directory")
		}
		if c == d {
			return 0, invalid("the archive cannot contain itself")
		}
		srcs = append(srcs, c)
	}
	tmp := path.Join(path.Dir(d), ".hx-archive-"+randID(8))
	f, err := j.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return 0, MapErr(err)
	}
	var aw archiveWriter
	if format == "zip" {
		aw = zipW{zip.NewWriter(f)}
	} else {
		g := gzip.NewWriter(f)
		aw = tarW{tar.NewWriter(g), g}
	}
	b := &budget{maxEntries: j.lim.MaxEntries, maxBytes: j.lim.MaxExtractBytes}
	var werr error
	for _, s := range srcs {
		if werr = j.addTree(aw, s, path.Base(s), d, tmp, b); werr != nil {
			break
		}
	}
	cerr := aw.close()
	ferr := f.Close()
	if err := errors.Join(werr, cerr, ferr); err != nil {
		_ = j.root.Remove(tmp)
		return 0, MapErr(err)
	}
	if err := j.root.Rename(tmp, d); err != nil {
		_ = j.root.Remove(tmp)
		return 0, MapErr(err)
	}
	return b.entries, nil
}

func (j *Jail) addTree(aw archiveWriter, p, name, dest, tmp string, b *budget) error {
	if p == dest || p == tmp || inTrash(p) {
		return nil
	}
	if err := b.addEntry(); err != nil {
		return err
	}
	fi, err := j.root.Lstat(p)
	if err != nil {
		return err
	}
	switch {
	case fi.IsDir():
		if err := aw.addDir(name, fi); err != nil {
			return err
		}
		f, err := j.root.Open(p)
		if err != nil {
			return err
		}
		des, err := f.ReadDir(-1)
		_ = f.Close()
		if err != nil {
			return err
		}
		for _, de := range des {
			if err := j.addTree(aw, path.Join(p, de.Name()), name+"/"+de.Name(), dest, tmp, b); err != nil {
				return err
			}
		}
	case fi.Mode().IsRegular():
		in, _, err := j.openRead(p)
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()
		if err := b.addBytes(fi.Size()); err != nil {
			return err
		}
		return aw.addFile(name, fi, in)
	default:
		b.skipped++
	}
	return nil
}

// safeEntryPath normalises an archive member name; unsafe names abort the extraction.
func safeEntryPath(name string) (string, error) {
	name = strings.ReplaceAll(name, `\`, "/")
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsRune(name, 0) {
		return "", invalid("archive contains an unsafe path")
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return "", invalid("archive contains an unsafe path")
		}
	}
	return path.Clean(name), nil
}

// Extract unpacks a .zip, .tar.gz/.tgz or .tar into destDir. Symlinks, hard links and device
// files are skipped; setuid/setgid bits are never applied; traversal aborts the extraction.
func (j *Jail) Extract(src, destDir string, overwrite bool) (int64, int64, error) {
	s, err := Clean(src)
	if err != nil {
		return 0, 0, err
	}
	dd, err := Clean(destDir)
	if err != nil {
		return 0, 0, err
	}
	if inTrash(dd) {
		return 0, 0, invalid("cannot extract into the trash")
	}
	f, st, err := j.openRead(s)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = f.Close() }()
	if dd != "." {
		if err := j.root.MkdirAll(dd, 0o755); err != nil {
			return 0, 0, MapErr(err)
		}
	}
	b := &budget{maxEntries: j.lim.MaxEntries, maxBytes: j.lim.MaxExtractBytes}
	lower := strings.ToLower(s)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		zr, err := zip.NewReader(f, st.Size())
		if err != nil {
			return 0, 0, invalid("not a valid zip file")
		}
		for _, zf := range zr.File {
			if err := j.extractOne(dd, zf.Name, zf.FileInfo(), func() (io.ReadCloser, error) { return zf.Open() }, overwrite, b, st.Size()); err != nil {
				return b.entries, b.skipped, err
			}
		}
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"), strings.HasSuffix(lower, ".tar"):
		var r io.Reader = f
		if !strings.HasSuffix(lower, ".tar") {
			gz, err := gzip.NewReader(f)
			if err != nil {
				return 0, 0, invalid("not a valid gzip file")
			}
			defer func() { _ = gz.Close() }()
			r = gz
		}
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return b.entries, b.skipped, invalid("corrupt tar archive")
			}
			fi := h.FileInfo()
			if h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeLink || (!fi.IsDir() && !fi.Mode().IsRegular()) {
				b.skipped++
				continue
			}
			if err := j.extractOne(dd, h.Name, fi, func() (io.ReadCloser, error) { return io.NopCloser(tr), nil }, overwrite, b, st.Size()); err != nil {
				return b.entries, b.skipped, err
			}
		}
	default:
		return 0, 0, invalid("unsupported archive type (use .zip, .tar.gz, .tgz or .tar)")
	}
	return b.entries, b.skipped, nil
}

func (j *Jail) extractOne(destDir, name string, fi fs.FileInfo, open func() (io.ReadCloser, error), overwrite bool, b *budget, archiveSize int64) error {
	rel, err := safeEntryPath(name)
	if err != nil {
		return err
	}
	target := path.Join(destDir, rel)
	if target == "." || inTrash(target) {
		return nil
	}
	if fi.Mode()&fs.ModeSymlink != 0 || (!fi.IsDir() && !fi.Mode().IsRegular()) {
		b.skipped++
		return nil
	}
	if err := b.addEntry(); err != nil {
		return err
	}
	if fi.IsDir() {
		return MapErr(j.root.MkdirAll(target, 0o755))
	}
	if parent := path.Dir(target); parent != "." {
		if err := j.root.MkdirAll(parent, 0o755); err != nil {
			return MapErr(err)
		}
	}
	if !overwrite && j.exists(target) && !j.isPreviewPage(target) {
		b.skipped++
		return nil
	}
	mode := fs.FileMode(0o644)
	if fi.Mode().Perm()&0o111 != 0 {
		mode = 0o755
	}
	rc, err := open()
	if err != nil {
		return invalid("cannot read archive member")
	}
	defer func() { _ = rc.Close() }()
	out, err := j.root.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return MapErr(err)
	}
	remaining := b.maxBytes - b.bytes
	n, err := io.Copy(out, io.LimitReader(rc, remaining+1))
	cerr := out.Close()
	if err != nil {
		return MapErr(err)
	}
	if cerr != nil {
		return MapErr(cerr)
	}
	if err := b.addBytes(n); err != nil {
		_ = j.root.Remove(target)
		return err
	}
	if archiveSize > 0 && b.bytes > 1<<30 && b.bytes/archiveSize > 200 {
		return invalid("compression ratio too high: refusing to continue (possible zip bomb)")
	}
	return nil
}

// isPreviewPage reports whether p is still the panel's placeholder page, which a real site replaces.
func (j *Jail) isPreviewPage(p string) bool {
	if fi, err := j.root.Lstat(p); err != nil || !fi.Mode().IsRegular() {
		return false
	}
	f, _, err := j.openRead(p)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	head, err := io.ReadAll(io.LimitReader(f, 512))
	return err == nil && strings.Contains(string(head), proto.PreviewMarker)
}

// ---- search and usage ----

// Search finds names containing query (case-insensitive) below dir.
func (j *Jail) Search(dir, query string) ([]string, error) {
	d, err := Clean(dir)
	if err != nil {
		return nil, err
	}
	q := strings.ToLower(strings.TrimSpace(query))
	if len(q) < 1 || len(q) > 100 {
		return nil, invalid("query must be 1-100 characters")
	}
	var out []string
	var visited int64
	_ = fs.WalkDir(j.root.FS(), d, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if visited++; visited > 500000 || len(out) >= 500 {
			return fs.SkipAll
		}
		if de.IsDir() && inTrash(p) {
			return fs.SkipDir
		}
		if p != d && strings.Contains(strings.ToLower(de.Name()), q) {
			out = append(out, p)
		}
		return nil
	})
	return out, nil
}

// Usage returns total size/file count below dir and the largest direct children.
func (j *Jail) Usage(dir string) (total, files int64, top []proto.FSEntry, err error) {
	d, err := Clean(dir)
	if err != nil {
		return 0, 0, nil, err
	}
	if _, err := j.root.Stat(d); err != nil {
		return 0, 0, nil, MapErr(err)
	}
	sizes := map[string]*proto.FSEntry{}
	var visited int64
	_ = fs.WalkDir(j.root.FS(), d, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if visited++; visited > 1000000 {
			return fs.SkipAll
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(p, d), "/")
		if rel == "" {
			return nil
		}
		child := rel
		if i := strings.IndexByte(rel, '/'); i >= 0 {
			child = rel[:i]
		}
		e := sizes[child]
		if e == nil {
			e = &proto.FSEntry{Name: child, Type: "file"}
			sizes[child] = e
		}
		if de.IsDir() {
			e.Type = "dir"
			return nil
		}
		if info, err := de.Info(); err == nil && info.Mode().IsRegular() {
			e.Size += info.Size()
			total += info.Size()
			files++
		}
		return nil
	})
	for _, e := range sizes {
		top = append(top, *e)
	}
	sort.Slice(top, func(a, b int) bool { return top[a].Size > top[b].Size })
	if len(top) > 50 {
		top = top[:50]
	}
	return total, files, top, nil
}
