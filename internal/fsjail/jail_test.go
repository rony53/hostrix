//go:build unix

package fsjail

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hostrix/hostrix/internal/proto"
)

// newJail creates <tmp>/home (the jail) and <tmp>/outside (a sensitive area next to it).
func newJail(t *testing.T) (*Jail, string, string) {
	t.Helper()
	tmp := t.TempDir()
	home, outside := filepath.Join(tmp, "home"), filepath.Join(tmp, "outside")
	for _, d := range []string{home, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("TOP SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	j, err := Open(home, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j, home, outside
}

func code(err error) string {
	var je *Error
	if errors.As(MapErr(err), &je) {
		return je.Code
	}
	return ""
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCleanRejectsTraversal(t *testing.T) {
	for _, p := range []string{"../x", "a/../../x", "a/..", "..", "a\\b", "a\x00b", "a\nb"} {
		if _, err := Clean(p); err == nil {
			t.Errorf("Clean(%q) accepted", p)
		}
	}
	for in, want := range map[string]string{"": ".", "/": ".", "/a/b": "a/b", "a//b/./c": "a/b/c"} {
		if got, err := Clean(in); err != nil || got != want {
			t.Errorf("Clean(%q) = %q,%v want %q", in, got, err, want)
		}
	}
}

func TestSymlinkEscapesAreBlocked(t *testing.T) {
	j, home, outside := newJail(t)
	// absolute symlink to a file outside, relative symlink out of the jail, symlinked directory
	_ = os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(home, "abs"))
	_ = os.Symlink("../outside/secret.txt", filepath.Join(home, "rel"))
	_ = os.Symlink(outside, filepath.Join(home, "dir"))

	for _, p := range []string{"abs", "rel", "dir/secret.txt"} {
		if _, _, _, err := j.Read(p, 0, 100); err == nil {
			t.Errorf("Read(%s) escaped the jail", p)
		}
	}
	if _, _, err := j.List("dir", 0, 100); err == nil {
		t.Error("List through escaping symlink dir succeeded")
	}
	if err := j.Put("dir/evil.txt", "abcdefgh", 0, []byte("x"), true); err == nil {
		t.Error("Put through escaping symlink dir succeeded")
	}
	if _, err := os.Stat(filepath.Join(outside, ".hx-upload-abcdefgh")); err == nil {
		t.Error("file was written outside the jail")
	}
	if err := j.Mkdir("dir/newdir", false); err == nil {
		t.Error("Mkdir through escaping symlink succeeded")
	}
	if err := j.Chmod("abs", 0o777); err == nil {
		t.Error("Chmod followed a symlink out of the jail")
	}
	if fi, _ := os.Stat(filepath.Join(outside, "secret.txt")); fi.Mode().Perm() != 0o644 {
		t.Error("outside file mode changed")
	}
	if err := j.Delete("dir/secret.txt", true); err == nil {
		t.Error("Delete through symlink succeeded")
	}
	if _, err := os.Stat(filepath.Join(outside, "secret.txt")); err != nil {
		t.Error("outside file was deleted")
	}
	// deleting the symlink itself is fine and leaves the target alone
	if err := j.Delete("dir", true); err != nil {
		t.Errorf("deleting the link itself: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "secret.txt")); err != nil {
		t.Error("deleting a symlink removed its target")
	}
	if err := j.Move("abs", "../outside/moved", false); err == nil {
		t.Error("Move to a '..' destination accepted")
	}
}

func TestUploadChunksCommitAndModePreserved(t *testing.T) {
	j, home, _ := newJail(t)
	if err := j.Put("up/a.txt", "upload01", 0, []byte("hello "), false); err == nil {
		t.Error("missing parent directory should fail")
	}
	_ = j.Mkdir("up", false)
	if err := j.Put("up/a.txt", "upload01", 0, []byte("hello "), false); err != nil {
		t.Fatal(err)
	}
	if err := j.Put("up/a.txt", "upload01", 6, []byte("world"), false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, "up/a.txt")); err == nil {
		t.Error("final file must not exist before commit")
	}
	if err := j.Commit("up/a.txt", "upload01", false); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "up/a.txt")); string(b) != "hello world" {
		t.Errorf("content %q", b)
	}
	// conflict without overwrite
	if err := j.Put("up/a.txt", "upload02", 0, []byte("x"), false); code(err) != "conflict" {
		t.Errorf("expected conflict, got %v", err)
	}
	// overwrite preserves the existing mode
	_ = os.Chmod(filepath.Join(home, "up/a.txt"), 0o600)
	_ = j.Put("up/a.txt", "upload03", 0, []byte("new"), true)
	if err := j.Commit("up/a.txt", "upload03", true); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(filepath.Join(home, "up/a.txt"))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode not preserved: %o", fi.Mode().Perm())
	}
	// abort removes the temp file; bad ids rejected
	_ = j.Put("up/b.txt", "upload04", 0, []byte("x"), false)
	if err := j.Abort("up/b.txt", "upload04"); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(home, "up", ".hx-upload-*")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
	if err := j.Put("up/c.txt", "../../etc", 0, []byte("x"), false); err == nil {
		t.Error("path-like upload id accepted")
	}
	if err := j.Put("up/d.txt", "upload05", 0, make([]byte, proto.MaxChunk+1), false); err == nil {
		t.Error("oversize chunk accepted")
	}
}

func TestReadChunksAndSpecialFiles(t *testing.T) {
	j, home, _ := newJail(t)
	write(t, filepath.Join(home, "f.txt"), "0123456789")
	b, size, eof, err := j.Read("f.txt", 2, 4)
	if err != nil || string(b) != "2345" || size != 10 || eof {
		t.Errorf("read: %q %d %v %v", b, size, eof, err)
	}
	b, _, eof, _ = j.Read("f.txt", 8, 100)
	if string(b) != "89" || !eof {
		t.Errorf("tail: %q %v", b, eof)
	}
	if _, _, _, err := j.Read(".", 0, 10); err == nil {
		t.Error("reading a directory must fail")
	}
	if err := syscall.Mkfifo(filepath.Join(home, "pipe"), 0o644); err != nil {
		t.Skip("mkfifo unsupported")
	}
	done := make(chan error, 1)
	go func() { _, _, _, err := j.Read("pipe", 0, 10); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("FIFO read should be refused")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reading a FIFO hung the helper")
	}
}

func TestMoveMkdirTouchChmod(t *testing.T) {
	j, home, _ := newJail(t)
	if err := j.Mkdir("a/b/c", false); err == nil {
		t.Error("non-recursive mkdir with missing parents must fail")
	}
	if err := j.Mkdir("a/b/c", true); err != nil {
		t.Fatal(err)
	}
	if err := j.Mkdir("a/b/c", false); code(err) != "conflict" {
		t.Errorf("duplicate mkdir: %v", err)
	}
	if err := j.Touch("a/file"); err != nil {
		t.Fatal(err)
	}
	if err := j.Touch("a/file"); code(err) != "conflict" {
		t.Errorf("duplicate touch: %v", err)
	}
	if err := j.Move("a", "a/b/c/inside", false); err == nil {
		t.Error("moving a dir into itself accepted")
	}
	if err := j.Move("a/file", "a/b/file", false); err != nil {
		t.Fatal(err)
	}
	_ = j.Touch("a/other")
	if err := j.Move("a/other", "a/b/file", false); code(err) != "conflict" {
		t.Errorf("move onto existing: %v", err)
	}
	if err := j.Move("a/other", "a/b/file", true); err != nil {
		t.Errorf("overwrite move: %v", err)
	}
	if err := j.Move("a/b", "a/c", false); err != nil {
		t.Fatal(err)
	}
	if err := j.Chmod("a/c/file", 0o4755); err == nil {
		t.Error("setuid accepted")
	}
	if err := j.Chmod("a/c/file", 0o640); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(home, "a/c/file")); fi.Mode().Perm() != 0o640 {
		t.Error("chmod not applied")
	}
	for _, p := range []string{".", ""} {
		if err := j.Move(p, "x", false); err == nil {
			t.Errorf("moving home (%q) accepted", p)
		}
	}
}

func TestTrashLifecycle(t *testing.T) {
	j, home, _ := newJail(t)
	write(t, filepath.Join(home, "docs/note.txt"), "hi")
	if err := j.Delete(".", false); err == nil {
		t.Error("deleting home accepted")
	}
	if err := j.Delete(".trash", true); err == nil {
		t.Error("deleting the trash dir itself accepted")
	}
	if err := j.Delete("docs/note.txt", false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, "docs/note.txt")); err == nil {
		t.Fatal("file still in place")
	}
	items, _ := j.ListTrash()
	if len(items) != 1 || items[0].Original != "docs/note.txt" {
		t.Fatalf("trash: %+v", items)
	}
	// the trash is invisible in the home listing and cannot be modified by normal ops
	es, _, _ := j.List(".", 0, 100)
	for _, e := range es {
		if e.Name == ".trash" {
			t.Error(".trash listed in home")
		}
	}
	if err := j.Mkdir(".trash/x", true); err == nil {
		t.Error("mkdir inside trash accepted")
	}
	// restore; conflict when the original name is taken again
	if err := j.RestoreTrash(items[0].ID); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "docs/note.txt")); string(b) != "hi" {
		t.Error("restored content wrong")
	}
	_ = j.Delete("docs/note.txt", false)
	write(t, filepath.Join(home, "docs/note.txt"), "new")
	items, _ = j.ListTrash()
	if err := j.RestoreTrash(items[0].ID); code(err) != "conflict" {
		t.Errorf("restore over existing: %v", err)
	}
	if err := j.RestoreTrash("../../etc"); err == nil {
		t.Error("bad trash id accepted")
	}
	if err := j.EmptyTrash(); err != nil {
		t.Fatal(err)
	}
	if items, _ := j.ListTrash(); len(items) != 0 {
		t.Error("trash not empty")
	}
	// permanent delete of a directory tree
	write(t, filepath.Join(home, "tree/a/b.txt"), "x")
	if err := j.Delete("tree", true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, "tree")); err == nil {
		t.Error("tree not deleted")
	}
}

func TestCopy(t *testing.T) {
	j, home, outside := newJail(t)
	write(t, filepath.Join(home, "src/a.txt"), "A")
	write(t, filepath.Join(home, "src/sub/b.txt"), "B")
	_ = os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(home, "src/link"))
	skipped, err := j.Copy("src", "dst", false)
	if err != nil || skipped != 1 {
		t.Fatalf("copy: skipped=%d err=%v", skipped, err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "dst/sub/b.txt")); string(b) != "B" {
		t.Error("nested file not copied")
	}
	if _, err := os.Lstat(filepath.Join(home, "dst/link")); err == nil {
		t.Error("symlink must not be copied (it could be turned into a read primitive)")
	}
	if _, err := j.Copy("src", "dst", false); code(err) != "conflict" {
		t.Errorf("copy onto existing: %v", err)
	}
	if _, err := j.Copy("src", "src/inner", false); err == nil {
		t.Error("copy into itself accepted")
	}
}

func makeZip(t *testing.T, entries map[string]string, symlinks map[string]string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte(body))
	}
	for name, target := range symlinks {
		h := &zip.FileHeader{Name: name}
		h.SetMode(os.ModeSymlink | 0o777)
		w, _ := zw.CreateHeader(h)
		_, _ = w.Write([]byte(target))
	}
	_ = zw.Close()
	return buf.Bytes()
}

func TestArchiveRoundTrip(t *testing.T) {
	j, home, _ := newJail(t)
	write(t, filepath.Join(home, "site/index.html"), "<h1>hi</h1>")
	write(t, filepath.Join(home, "site/css/a.css"), "body{}")
	for _, format := range []string{"zip", "tar.gz"} {
		dest := "site." + format
		if _, err := j.Archive([]string{"site"}, dest, format, false); err != nil {
			t.Fatalf("%s archive: %v", format, err)
		}
		out := "out-" + strings.ReplaceAll(format, ".", "")
		n, _, err := j.Extract(dest, out, false)
		if err != nil || n < 3 {
			t.Fatalf("%s extract: n=%d err=%v", format, n, err)
		}
		if b, _ := os.ReadFile(filepath.Join(home, out, "site/css/a.css")); string(b) != "body{}" {
			t.Errorf("%s roundtrip content wrong", format)
		}
	}
	if _, err := j.Archive([]string{"site"}, "site.zip", "zip", false); code(err) != "conflict" {
		t.Errorf("archive onto existing: %v", err)
	}
	if _, err := j.Archive([]string{"."}, "all.zip", "zip", false); err == nil {
		t.Error("archiving the whole home accepted")
	}
	if _, err := j.Archive([]string{"site"}, "x.rar", "rar", false); err == nil {
		t.Error("bad format accepted")
	}
}

func TestExtractMaliciousArchives(t *testing.T) {
	j, home, outside := newJail(t)
	// zip-slip
	slip := makeZip(t, map[string]string{"ok.txt": "fine", "../../outside/pwned.txt": "pwned"}, nil)
	_ = os.WriteFile(filepath.Join(home, "slip.zip"), slip, 0o644)
	if _, _, err := j.Extract("slip.zip", "x", false); err == nil {
		t.Error("zip-slip accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "pwned.txt")); err == nil {
		t.Fatal("zip-slip wrote outside the jail")
	}
	// absolute and backslash traversal
	for _, name := range []string{"/etc/cron.d/evil", `..\..\evil`} {
		z := makeZip(t, map[string]string{name: "x"}, nil)
		_ = os.WriteFile(filepath.Join(home, "bad.zip"), z, 0o644)
		if _, _, err := j.Extract("bad.zip", "y", true); err == nil {
			t.Errorf("entry %q accepted", name)
		}
	}
	// symlink members are skipped, and a later file through the "link" cannot escape
	sym := makeZip(t, map[string]string{"data.txt": "ok"}, map[string]string{"escape": outside})
	_ = os.WriteFile(filepath.Join(home, "sym.zip"), sym, 0o644)
	n, skipped, err := j.Extract("sym.zip", "z", false)
	if err != nil || skipped != 1 || n != 1 {
		t.Fatalf("symlink zip: n=%d skipped=%d err=%v", n, skipped, err)
	}
	if _, err := os.Lstat(filepath.Join(home, "z/escape")); err == nil {
		t.Error("symlink member was created")
	}
	// tar with setuid file, symlink, and traversal
	var tb bytes.Buffer
	gz := gzip.NewWriter(&tb)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "suid", Mode: 0o4755, Size: 1, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("x"))
	_ = tw.WriteHeader(&tar.Header{Name: "lnk", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
	_ = tw.Close()
	_ = gz.Close()
	_ = os.WriteFile(filepath.Join(home, "t.tar.gz"), tb.Bytes(), 0o644)
	if _, skipped, err := j.Extract("t.tar.gz", "t", false); err != nil || skipped != 1 {
		t.Fatalf("tar: skipped=%d err=%v", skipped, err)
	}
	if fi, err := os.Stat(filepath.Join(home, "t/suid")); err != nil || fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		t.Errorf("setuid bit survived extraction: %v %v", fi, err)
	}
	var tb2 bytes.Buffer
	gz2 := gzip.NewWriter(&tb2)
	tw2 := tar.NewWriter(gz2)
	_ = tw2.WriteHeader(&tar.Header{Name: "../../outside/evil", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
	_, _ = tw2.Write([]byte("x"))
	_ = tw2.Close()
	_ = gz2.Close()
	_ = os.WriteFile(filepath.Join(home, "e.tgz"), tb2.Bytes(), 0o644)
	if _, _, err := j.Extract("e.tgz", "e", false); err == nil {
		t.Error("tar traversal accepted")
	}
	// not an archive / wrong type
	_ = os.WriteFile(filepath.Join(home, "fake.zip"), []byte("nope"), 0o644)
	if _, _, err := j.Extract("fake.zip", "f", false); err == nil {
		t.Error("garbage zip accepted")
	}
	if _, _, err := j.Extract("slip.zip", "../outside", false); err == nil {
		t.Error("destination outside accepted")
	}
}

func TestExtractLimits(t *testing.T) {
	j, home, _ := newJail(t)
	j.lim.MaxEntries = 3
	z := makeZip(t, map[string]string{"a": "1", "b": "2", "c": "3", "d": "4"}, nil)
	_ = os.WriteFile(filepath.Join(home, "many.zip"), z, 0o644)
	if _, _, err := j.Extract("many.zip", "m", false); err == nil {
		t.Error("entry limit not enforced")
	}
	j.lim = DefaultLimits()
	j.lim.MaxExtractBytes = 10
	z = makeZip(t, map[string]string{"big": strings.Repeat("A", 1000)}, nil)
	_ = os.WriteFile(filepath.Join(home, "big.zip"), z, 0o644)
	if _, _, err := j.Extract("big.zip", "b", false); err == nil {
		t.Error("byte limit not enforced")
	}
	if _, err := os.Stat(filepath.Join(home, "b/big")); err == nil {
		t.Error("over-limit file left behind")
	}
}

func TestSearchAndUsage(t *testing.T) {
	j, home, _ := newJail(t)
	write(t, filepath.Join(home, "a/Report.TXT"), "12345")
	write(t, filepath.Join(home, "a/b/report2.md"), "123")
	write(t, filepath.Join(home, "c/other.bin"), strings.Repeat("x", 100))
	_ = j.Delete("a/b/report2.md", false) // goes to trash: must not be found
	got, err := j.Search(".", "report")
	if err != nil || len(got) != 1 || got[0] != "a/Report.TXT" {
		t.Errorf("search: %v %v", got, err)
	}
	if _, err := j.Search(".", ""); err == nil {
		t.Error("empty query accepted")
	}
	total, files, top, err := j.Usage(".")
	if err != nil || files < 2 || total < 105 {
		t.Fatalf("usage: %d %d %v", total, files, err)
	}
	if len(top) == 0 || top[0].Name != "c" {
		t.Errorf("top children: %+v", top)
	}
}

func TestListPagingAndOrder(t *testing.T) {
	j, home, _ := newJail(t)
	_ = os.Mkdir(filepath.Join(home, "zdir"), 0o755)
	write(t, filepath.Join(home, "b.txt"), "")
	write(t, filepath.Join(home, "A.txt"), "")
	es, total, err := j.List(".", 0, 100)
	if err != nil || total != 3 || es[0].Name != "zdir" || es[1].Name != "A.txt" || es[2].Name != "b.txt" {
		t.Errorf("order: %+v %d %v", es, total, err)
	}
	es, total, _ = j.List(".", 1, 1)
	if len(es) != 1 || total != 3 || es[0].Name != "A.txt" {
		t.Errorf("paging: %+v", es)
	}
	if _, _, err := j.List("b.txt", 0, 10); err == nil {
		t.Error("listing a file accepted")
	}
}

func TestDoDispatch(t *testing.T) {
	j, _, _ := newJail(t)
	if _, err := j.Do(&proto.FSRequest{Op: "rm -rf"}); err == nil {
		t.Error("unknown op accepted")
	}
	if _, err := j.Do(&proto.FSRequest{Op: "mkdir", Path: "x"}); err != nil {
		t.Fatal(err)
	}
	r, err := j.Do(&proto.FSRequest{Op: "list", Path: "."})
	if err != nil || len(r.Entries) != 1 {
		t.Errorf("list via Do: %+v %v", r, err)
	}
}
