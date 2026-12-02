//go:build linux

package actions

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hostrix/hostrix/internal/proto"
)

func TestGitDeploy(t *testing.T) {
	s := newSvc(t)
	s.Paths.GitDir = filepath.Join(s.root, "git")
	good := proto.GitDeployArgs{Owner: alice, ID: 3, Repo: "git@github.com:a/b.git", Branch: "main", Dir: "domains/x.com/public_html",
		Key: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"}
	for _, change := range []func(*proto.GitDeployArgs){
		func(a *proto.GitDeployArgs) { a.Repo = "ext::sh -c id" },
		func(a *proto.GitDeployArgs) { a.Branch = "--upload-pack=x" },
		func(a *proto.GitDeployArgs) { a.Dir = "../bobby" },
		func(a *proto.GitDeployArgs) { a.Dir = ".ssh" },
		func(a *proto.GitDeployArgs) { a.Key = "x" },
	} {
		a := good
		change(&a)
		if _, err := s.call(t, gitDeploy, aliceA, a); err == nil {
			t.Errorf("accepted %+v", a)
		}
	}
	if s.f.called("systemd-run") != 0 {
		t.Fatalf("an invalid request ran git: %v", s.f.calls)
	}
	if _, err := s.call(t, gitDeploy, aliceA, good); err != nil {
		t.Fatal(err)
	}
	if s.f.called("systemd-run --unit=hostrix-git-u10000-3-") != 4 {
		t.Errorf("calls: %v", s.f.calls)
	}
	all := strings.Join(s.f.calls, "\n")
	for _, want := range []string{"User=alice", "--git-dir=" + s.home("alice") + "/.hostrix-git-3", "GIT_ALLOW_PROTOCOL=https:ssh",
		"fetch --depth=1 --no-tags git@github.com:a/b.git refs/heads/main"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in %s", want, all)
		}
	}
	if strings.Contains(all, "BEGIN OPENSSH") {
		t.Error("the private key appears on a command line")
	}
	key := filepath.Join(s.Paths.GitDir, "u10000-3.key")
	if st, err := os.Stat(key); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("key file: %v %v", st, err)
	}
	if _, err := s.call(t, gitRemove, aliceA, proto.GitRemoveArgs{Owner: alice, ID: 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(key); !os.IsNotExist(err) {
		t.Error("key left behind")
	}
}
