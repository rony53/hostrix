package actions

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

// A tenant controls everything inside the home. Root must not create or hand over anything
// outside it through a symlink the tenant planted.

// victim is a root-owned directory outside the home, standing in for /etc.
func victim(t *testing.T) string {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("needs root: checks real file ownership")
	}
	d := filepath.Join(t.TempDir(), "etc")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

func untouched(t *testing.T, d string) {
	t.Helper()
	st, err := os.Stat(d)
	if err != nil {
		t.Fatal(err)
	}
	if uid := st.Sys().(*syscall.Stat_t).Uid; uid != 0 {
		t.Errorf("%s was handed to uid %d", d, uid)
	}
	if es, _ := os.ReadDir(d); len(es) != 0 {
		t.Errorf("root created %v inside %s", es, d)
	}
}

func realChown(e *Env) { e.Chown, e.RootChown = os.Chown, (*os.Root).Lchown }

func plant(t *testing.T, target, link string) {
	t.Helper()
	_ = os.RemoveAll(link)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func TestDomainApplyDoesNotFollowPlantedSymlink(t *testing.T) {
	out := victim(t)
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	realChown(w.Env)
	plant(t, out, filepath.Join(w.home("alice"), "domains"))
	s := spec("example.com", 10000, "alice")
	s.DocRoot = "domains/example.com/public_html"
	if _, err := w.apply(t, admin, s); err == nil {
		t.Error("document root through an escaping symlink accepted")
	}
	untouched(t, out)
}

func TestFTPSyncDoesNotFollowPlantedSymlink(t *testing.T) {
	out := victim(t)
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	realChown(w.Env)
	w.Paths.FTPPasswd = filepath.Join(w.root, "ftp/passwd")
	w.Paths.FTPPDB = filepath.Join(w.root, "ftp/pdb")
	plant(t, out, filepath.Join(w.home("alice"), "up"))
	ctx := context.WithValue(context.Background(), actorKey{}, admin)
	_, err := ftpSync(ctx, w.Env, raw(t, proto.FTPSyncArgs{Owner: proto.Owner{Username: "alice", UID: 10000, GID: 10000},
		Accounts: []proto.FTPAccount{{Username: "alice_up", Hash: "$2a$10$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyzABCDE", HomeSubdir: "up/inbox"}}}))
	if err == nil {
		t.Error("FTP home through an escaping symlink accepted")
	}
	untouched(t, out)
}

func TestAccountCreateRerunDoesNotFollowPlantedSymlink(t *testing.T) {
	out := victim(t)
	e, _ := testEnv(t)
	realChown(e)
	if _, err := accountCreate(context.Background(), e, raw(t, createArgs("alice", 10000))); err != nil {
		t.Fatal(err)
	}
	plant(t, out, filepath.Join(e.home("alice"), accountDirs[0]))
	_, _ = accountCreate(context.Background(), e, raw(t, createArgs("alice", 10000)))
	untouched(t, out)
}

// runs without root: every folder created for a new site is still handed to the tenant
func TestDomainApplyOwnsEveryFolderItCreates(t *testing.T) {
	w := newWebEnv(t)
	w.addAccount("alice", 10000)
	var got []string
	w.RootChown = func(_ *os.Root, name string, _, _ int) error { got = append(got, name); return nil }
	_ = os.Mkdir(filepath.Join(w.home("alice"), "domains"), 0o700)
	s := spec("example.com", 10000, "alice")
	s.DocRoot = "domains/example.com/public_html"
	if _, err := w.apply(t, admin, s); err != nil {
		t.Fatal(err)
	}
	if want := "domains/example.com,domains/example.com/public_html"; strings.Join(got, ",") != want {
		t.Errorf("chowned %v, want %s", got, want)
	}
}
