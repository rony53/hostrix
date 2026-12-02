package actions

// Git deployments run git as the account inside the same sandbox as its applications. The
// repository metadata lives in ~/.hostrix-git-<id>, never inside the checked out folder, so it cannot
// be downloaded from a website. The SSH key reaches git as a systemd credential.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/agent/execx"
	"github.com/hostrix/hostrix/internal/gitspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/validate"
)

func (e *Env) gitKeyPath(uid, id int64) string {
	return filepath.Join(e.Paths.GitDir, fmt.Sprintf("u%d-%d.key", uid, id))
}

func gitDeploy(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.GitDeployArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	if a.ID <= 0 {
		return nil, fmt.Errorf("%w: invalid deployment id", validate.ErrInvalid)
	}
	if err := gitspec.Repo(a.Repo); err != nil {
		return nil, err
	}
	if err := gitspec.Branch(a.Branch); err != nil {
		return nil, err
	}
	dir, err := gitspec.Dir(a.Dir)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(a.Key, "-----BEGIN ") || len(a.Key) > 4096 {
		return nil, fmt.Errorf("%w: invalid deploy key", validate.ErrInvalid)
	}
	defer e.Locks.Lock(fmt.Sprintf("git:%d:%d", a.Owner.UID, a.ID))()
	if err := os.MkdirAll(e.Paths.GitDir, 0o700); err != nil {
		return nil, err
	}
	key := e.gitKeyPath(a.Owner.UID, a.ID)
	if _, err := writeIfChanged(key, a.Key, 0o600); err != nil {
		return nil, err
	}
	home := filepath.Join(e.Paths.HomeBase, a.Owner.Username)
	gitDir := "--git-dir=" + filepath.Join(home, fmt.Sprintf(".hostrix-git-%d", a.ID)) // directly in the home: git init makes one level
	workTree := "--work-tree=" + filepath.Join(home, dir)
	step := func(name string, limit time.Duration, args ...string) (execx.Result, error) {
		unit := fmt.Sprintf("hostrix-git-u%d-%d-%s", a.Owner.UID, a.ID, name)
		ssh := "ssh -i /run/credentials/" + unit + ".service/key -o IdentitiesOnly=yes -o BatchMode=yes" +
			" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=" + filepath.Join(home, ".hostrix-known-hosts")
		run := []string{"--unit=" + unit, "--wait", "--collect", "--pipe", "--quiet",
			fmt.Sprintf("--property=RuntimeMaxSec=%d", int(limit.Seconds())), "--property=WorkingDirectory=" + home,
			"--property=LoadCredential=key:" + key, "--setenv=HOME=" + home, "--setenv=GIT_SSH_COMMAND=" + ssh,
			"--setenv=GIT_ALLOW_PROTOCOL=https:ssh", "--setenv=GIT_TERMINAL_PROMPT=0"}
		for _, p := range e.sandbox(a.Owner) {
			run = append(run, "--property="+p)
		}
		run = append(append(run, "/usr/bin/git", gitDir, workTree), args...)
		res, err := e.Run.Run(ctx, execx.Cmd{Bin: "systemd-run", Args: run, Timeout: limit + 5*time.Second})
		if err == nil && res.Code != 0 {
			err = perr(proto.CodeInvalid, "git %s failed: %s", name, tail(strings.TrimSpace(res.Stderr+"\n"+res.Stdout), 1500))
		}
		return res, err
	}
	if _, err := step("init", 10*time.Second, "init", "--quiet"); err != nil {
		return nil, err
	}
	fetch, err := step("fetch", 80*time.Second, "fetch", "--depth=1", "--no-tags", a.Repo, "refs/heads/"+a.Branch)
	if err != nil {
		return nil, err
	}
	// files tracked by the repository are overwritten; other files in the folder are left alone
	reset, err := step("reset", 25*time.Second, "reset", "--hard", "FETCH_HEAD")
	if err != nil {
		return nil, err
	}
	head, err := step("log", 10*time.Second, "log", "-1", "--format=%h %s")
	if err != nil {
		return nil, err
	}
	return proto.GitResult{Commit: strings.TrimSpace(head.Stdout), Output: tail(strings.TrimSpace(fetch.Stderr+"\n"+reset.Stdout), 4000)}, nil
}

func gitRemove(ctx context.Context, e *Env, raw json.RawMessage) (any, error) {
	var a proto.GitRemoveArgs
	if err := decode(raw, &a); err != nil {
		return nil, err
	}
	if err := e.requireOwner(ctx, a.Owner); err != nil {
		return nil, err
	}
	if a.ID <= 0 {
		return nil, fmt.Errorf("%w: invalid deployment id", validate.ErrInvalid)
	}
	if err := os.Remove(e.gitKeyPath(a.Owner.UID, a.ID)); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return proto.ActionResult{}, nil
}

func (e *Env) removeAccountGit(uid int64) []string {
	var warnings []string
	keys, _ := filepath.Glob(filepath.Join(e.Paths.GitDir, fmt.Sprintf("u%d-*.key", uid)))
	for _, k := range keys {
		if err := os.Remove(k); err != nil && !os.IsNotExist(err) {
			warnings = append(warnings, "deploy key: "+err.Error())
		}
	}
	return warnings
}
