package api

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/gitspec"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

const maxGitDeploys = 20

func gitKeyAAD(userID int64) []byte    { return []byte("git.key:" + idStr(userID)) }
func gitSecretAAD(userID int64) []byte { return []byte("git.secret:" + idStr(userID)) }

// ---- running deployments ----

// beginDeploy claims a deployment. If it is already running and queue is set (a push arrived),
// one more run is remembered: any number of pushes meanwhile result in a single further run.
func (s *Server) beginDeploy(id int64, queue bool) bool {
	s.deployMu.Lock()
	defer s.deployMu.Unlock()
	if _, running := s.deploying[id]; running {
		if queue {
			s.deploying[id] = true
		}
		return false
	}
	if s.deploying == nil {
		s.deploying = map[int64]bool{}
	}
	s.deploying[id] = false
	return true
}

// endDeploy releases the claim, unless another run was queued: then it is kept and true returned.
func (s *Server) endDeploy(id int64) bool {
	s.deployMu.Lock()
	defer s.deployMu.Unlock()
	if s.deploying[id] {
		s.deploying[id] = false
		return true
	}
	delete(s.deploying, id)
	return false
}

func (s *Server) isDeploying(id int64) bool {
	s.deployMu.Lock()
	defer s.deployMu.Unlock()
	_, ok := s.deploying[id]
	return ok
}

// runDeployLoop deploys a claimed deployment in the background until nothing more is queued.
func (s *Server) runDeployLoop(id int64) {
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		for again := true; again; again = s.endDeploy(id) {
			s.backgroundDeploy(id)
		}
	}()
}

func (s *Server) backgroundDeploy(id int64) {
	defer func() {
		if v := recover(); v != nil {
			s.Log.Error("panic in deployment", "deployment", id, "panic", fmt.Sprint(v))
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), backupTimeout)
	defer cancel()
	g, err := s.Store.GetGitDeploy(ctx, id)
	if err != nil {
		return
	}
	o, err := s.Store.GetUser(ctx, g.UserID)
	if err != nil || o.Status != "active" {
		return
	}
	if err := s.runDeploy(ctx, &principal{User: o}, o, g); err != nil {
		s.Log.Warn("deployment: cannot save the result", "deployment", id, "err", err)
	}
}

// runDeploy deploys and records the outcome. The returned error is only about recording it.
func (s *Server) runDeploy(ctx context.Context, p *principal, o *store.User, g *store.GitDeploy) error {
	if err := s.Store.SetGitResult(ctx, g.ID, "running", "", ""); err != nil {
		return err
	}
	commit, output, err := s.deployOnce(ctx, p, o, g)
	status := "ok"
	if err != nil {
		status, output = "failed", strings.TrimSpace(output+"\n"+err.Error())
	}
	return s.Store.SetGitResult(context.WithoutCancel(ctx), g.ID, status, commit, output)
}

func (s *Server) deployOnce(ctx context.Context, p *principal, o *store.User, g *store.GitDeploy) (commit, output string, err error) {
	if o.UID == nil {
		return "", "", fmt.Errorf("the account has no system user")
	}
	if _, err := s.fs(ctx, p, o, proto.FSRequest{Op: "mkdir", Path: g.Dir, Overwrite: true}); err != nil { // Overwrite = parents
		return "", "", fmt.Errorf("create the target folder: %w", err)
	}
	key, err := s.Key.Open(g.KeyEnc, gitKeyAAD(o.ID))
	if err != nil {
		return "", "", fmt.Errorf("cannot decrypt the deploy key: %w", err)
	}
	var res proto.GitResult
	if err := s.Agent.Call(ctx, proto.ActGitDeploy, p.actor(), proto.GitDeployArgs{Owner: owner(o), ID: g.ID, Repo: g.Repo, Branch: g.Branch, Dir: g.Dir, Key: string(key)}, &res); err != nil {
		return "", "", err
	}
	commit, output = res.Commit, res.Output
	// an application living in the deployed folder gets its packages and is restarted
	apps, err := s.Store.ListApps(ctx, o.ID)
	if err != nil {
		return commit, output, err
	}
	for _, a := range apps {
		if a.Dir != g.Dir {
			continue
		}
		ops := []string{"install"}
		if a.Status == "running" {
			ops = append(ops, "restart")
		}
		for _, op := range ops {
			var r proto.AppResult
			if err := s.Agent.Call(ctx, proto.ActAppControl, p.actor(), proto.AppControlArgs{Owner: owner(o), ID: a.ID, Op: op, Dir: a.Dir}, &r); err != nil {
				return commit, output, fmt.Errorf("application %s: %s: %w", a.Name, op, err)
			}
		}
		output = strings.TrimSpace(output + "\napplication " + a.Name + ": " + strings.Join(ops, ", ") + " done")
	}
	return commit, output, nil
}

// ---- handlers ----

type gitView struct {
	*store.GitDeploy
	Running bool `json:"running"`
}

func (s *Server) viewGit(g *store.GitDeploy) gitView {
	v := gitView{GitDeploy: g, Running: s.isDeploying(g.ID)}
	if g.Status == "running" && !v.Running { // the panel restarted in the middle of it
		g.Status, g.Output = "failed", "interrupted: deploy again"
	}
	return v
}

func (rt *router) gitList(w http.ResponseWriter, r *http.Request, p *principal) {
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	list, err := rt.s.Store.ListGitDeploys(r.Context(), o.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	out := []gitView{}
	for _, g := range list {
		out = append(out, rt.s.viewGit(g))
	}
	writeJSON(w, 200, map[string]any{"deployments": out})
}

func (rt *router) gitCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	o := rt.fsTarget(w, r, p)
	if o == nil {
		return
	}
	var req struct {
		Repo   string `json:"repo"`
		Branch string `json:"branch"`
		Dir    string `json:"dir"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	g := store.GitDeploy{UserID: o.ID, Repo: strings.TrimSpace(req.Repo), Branch: strings.TrimSpace(req.Branch), AutoDeploy: true}
	if g.Branch == "" {
		g.Branch = "main"
	}
	err := gitspec.Repo(g.Repo)
	if err == nil {
		err = gitspec.Branch(g.Branch)
	}
	if err == nil {
		g.Dir, err = gitspec.Dir(strings.TrimSpace(req.Dir))
	}
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	existing, err := s.Store.ListGitDeploys(ctx, o.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if len(existing) >= maxGitDeploys {
		writeProblem(w, 403, "quota_exceeded", "Quota exceeded", fmt.Sprintf("at most %d deployments per account", maxGitDeploys), nil)
		return
	}
	if err := s.newGitSecrets(&g, o.Username); err != nil {
		s.fail(w, r, err, false)
		return
	}
	id, err := s.Store.CreateGitDeploy(ctx, g)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	created, err := s.Store.GetGitDeploy(ctx, id)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "git.create", "git", idStr(id), "success", map[string]any{"repo": g.Repo, "dir": g.Dir})
	writeJSON(w, 201, map[string]any{"deployment": s.viewGit(created)})
}

// newGitSecrets generates the deploy key pair and the webhook secret; both are stored encrypted.
func (s *Server) newGitSecrets(g *store.GitDeploy, username string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return err
	}
	blk, err := ssh.MarshalPrivateKey(priv, "hostrix-deploy-"+username)
	if err != nil {
		return err
	}
	g.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " hostrix-deploy-" + username
	if g.KeyEnc, err = s.Key.Seal(pem.EncodeToMemory(blk), gitKeyAAD(g.UserID)); err != nil {
		return err
	}
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	g.SecretEnc, err = s.Key.Seal([]byte(hex.EncodeToString(secret)), gitSecretAAD(g.UserID))
	return err
}

func (rt *router) loadGit(w http.ResponseWriter, r *http.Request, p *principal) (*store.GitDeploy, *store.User) {
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	g, err := rt.s.Store.GetGitDeploy(r.Context(), id)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	o, err := rt.s.Store.GetUser(r.Context(), g.UserID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	if !rt.can(w, r, p, auth.AccountView, o) {
		return nil, nil
	}
	if o.Status != "active" && p.User.Role == "user" {
		writeProblem(w, 403, "account_suspended", "Account suspended", "", nil)
		return nil, nil
	}
	return g, o
}

// gitGet returns one deployment including the webhook secret (interactive sessions only).
func (rt *router) gitGet(w http.ResponseWriter, r *http.Request, p *principal) {
	g, o := rt.loadGit(w, r, p)
	if g == nil {
		return
	}
	secret, err := rt.s.Key.Open(g.SecretEnc, gitSecretAAD(o.ID))
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	writeJSON(w, 200, map[string]any{"deployment": rt.s.viewGit(g), "webhook_secret": string(secret), "webhook_path": "/api/v1/hooks/git/" + idStr(g.ID)})
}

func (rt *router) gitPatch(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	g, _ := rt.loadGit(w, r, p)
	if g == nil {
		return
	}
	var req struct {
		Branch *string `json:"branch"`
		Auto   *bool   `json:"auto_deploy"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if req.Branch != nil {
		g.Branch = strings.TrimSpace(*req.Branch)
		if err := gitspec.Branch(g.Branch); err != nil {
			s.fail(w, r, err, false)
			return
		}
	}
	if req.Auto != nil {
		g.AutoDeploy = *req.Auto
	}
	if err := s.Store.SetGitOptions(r.Context(), g.ID, g.Branch, g.AutoDeploy); err != nil {
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "git.update", "git", idStr(g.ID), "success", nil)
	writeJSON(w, 200, map[string]any{"deployment": s.viewGit(g)})
}

func (rt *router) gitDeployNow(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	g, o := rt.loadGit(w, r, p)
	if g == nil {
		return
	}
	if o.Status != "active" {
		s.fail(w, r, fmt.Errorf("%w: the account is suspended", validate.ErrInvalid), false)
		return
	}
	if !s.beginDeploy(g.ID, false) {
		writeProblem(w, 409, "conflict", "Conflict", "this deployment is already running", nil)
		return
	}
	defer func() {
		if s.endDeploy(g.ID) { // a push arrived meanwhile
			s.runDeployLoop(g.ID)
		}
	}()
	ctx, cancel := longRequest(w, r)
	defer cancel()
	if err := s.runDeploy(ctx, p, o, g); err != nil {
		s.fail(w, r, err, false)
		return
	}
	done, err := s.Store.GetGitDeploy(ctx, g.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	outcome := "success"
	if done.Status != "ok" {
		outcome = "failure"
	}
	s.auditLog(r, p, "git.deploy", "git", idStr(g.ID), outcome, map[string]any{"commit": done.Commit})
	writeJSON(w, 200, map[string]any{"deployment": done})
}

func (rt *router) gitDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	g, o := rt.loadGit(w, r, p)
	if g == nil {
		return
	}
	if !s.beginDeploy(g.ID, false) {
		writeProblem(w, 409, "conflict", "Conflict", "wait for the running deployment to finish", nil)
		return
	}
	defer func() { // a push queued during the delete finds no row and does nothing
		for s.endDeploy(g.ID) {
		}
	}()
	if o.UID != nil {
		if err := s.Agent.Call(r.Context(), proto.ActGitRemove, p.actor(), proto.GitRemoveArgs{Owner: owner(o), ID: g.ID}, nil); err != nil {
			s.fail(w, r, err, p.User.Role == "admin")
			return
		}
	}
	if err := s.Store.DeleteGitDeploy(r.Context(), g.ID); err != nil {
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "git.delete", "git", idStr(g.ID), "success", map[string]any{"repo": g.Repo})
	w.WriteHeader(http.StatusNoContent) // the checked out files stay
}

// ---- push webhook ----

// signedBy accepts GitHub/Gitea (HMAC of the body) and GitLab (shared token) deliveries.
func signedBy(r *http.Request, body []byte, secret string) bool {
	if sig, ok := strings.CutPrefix(r.Header.Get("X-Hub-Signature-256"), "sha256="); ok {
		got, err := hex.DecodeString(sig)
		if err != nil {
			return false
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		return hmac.Equal(got, mac.Sum(nil))
	}
	tok := r.Header.Get("X-Gitlab-Token")
	return tok != "" && crypto.Equal(tok, secret)
}

// pushedRef extracts the pushed ref from a JSON or form encoded push payload.
func pushedRef(contentType string, body []byte) string {
	if strings.HasPrefix(contentType, "application/x-www-form-urlencoded") {
		v, err := url.ParseQuery(string(body))
		if err != nil {
			return ""
		}
		body = []byte(v.Get("payload"))
	}
	var push struct {
		Ref string `json:"ref"`
	}
	if json.Unmarshal(body, &push) != nil {
		return ""
	}
	return push.Ref
}

// gitHook is called by the Git server, without a session: the delivery must prove knowledge of the
// deployment's secret. Nothing from the payload is used except the pushed branch name.
func (rt *router) gitHook(w http.ResponseWriter, r *http.Request) {
	s := rt.s
	ctx := r.Context()
	if ok, _ := s.hookIP.Allow(clientIP(r)); !ok {
		writeProblem(w, 429, "rate_limited", "Too many requests", "", nil)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeProblem(w, 413, "too_large", "Payload too large", "", nil)
		return
	}
	refuse := func() { writeProblem(w, 401, "unauthenticated", "Authentication required", "", nil) } // same answer for unknown ids
	id, err := pathID(r, "id")
	if err != nil {
		refuse()
		return
	}
	g, err := s.Store.GetGitDeploy(ctx, id)
	if err != nil {
		refuse()
		return
	}
	secret, err := s.Key.Open(g.SecretEnc, gitSecretAAD(g.UserID))
	if err != nil || !signedBy(r, body, string(secret)) {
		refuse()
		return
	}
	reply := func(code int, status string) { writeJSON(w, code, map[string]string{"status": status}) }
	if r.Header.Get("X-GitHub-Event") == "ping" {
		reply(200, "pong")
		return
	}
	o, err := s.Store.GetUser(ctx, g.UserID)
	if err != nil || o.Status != "active" || !g.AutoDeploy || pushedRef(r.Header.Get("Content-Type"), body) != "refs/heads/"+g.Branch {
		reply(200, "ignored")
		return
	}
	s.auditLog(r, &principal{User: o}, "git.push", "git", idStr(g.ID), "success", nil)
	if s.beginDeploy(g.ID, true) {
		s.runDeployLoop(g.ID)
	}
	reply(202, "queued")
}
