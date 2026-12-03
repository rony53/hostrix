package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/svcspec"
	"github.com/hostrix/hostrix/internal/validate"
	"github.com/hostrix/hostrix/internal/webspec"
)

func hostOnly(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		return h
	}
	return r.Host
}

// syncFTP publishes the account's active FTP users (none while the account is suspended).
func (s *Server) syncFTP(ctx context.Context, p *principal, o *store.User) error {
	if o.UID == nil {
		return nil
	}
	accs, err := s.Store.ListFTP(ctx, o.ID)
	if err != nil {
		return err
	}
	list := []proto.FTPAccount{}
	if o.Status == "active" {
		for _, a := range accs {
			if a.Status == "active" {
				list = append(list, proto.FTPAccount{Username: a.Username, Hash: a.PasswordHash, HomeSubdir: a.HomeSubdir, QuotaMB: a.QuotaMB})
			}
		}
	}
	return s.Agent.Call(ctx, proto.ActFTPSync, p.actor(), proto.FTPSyncArgs{Owner: owner(o), Accounts: list}, nil)
}

// syncSSH publishes authorized keys and shell policy (nothing while the account is suspended).
func (s *Server) syncSSH(ctx context.Context, p *principal, o *store.User) error {
	if o.UID == nil {
		return nil
	}
	keys, err := s.Store.ListSSHKeys(ctx, o.ID)
	if err != nil {
		return err
	}
	lines := []string{}
	if o.Status == "active" {
		for _, k := range keys {
			if k.Authorized {
				lines = append(lines, k.PublicKey)
			}
		}
	}
	shell := o.ShellAccess
	if shell != "jailed" {
		shell = "none"
	}
	return s.Agent.Call(ctx, proto.ActSSHSync, p.actor(), proto.SSHSyncArgs{Owner: owner(o), Keys: lines, Shell: shell}, nil)
}

// syncAccess re-applies FTP and SSH access (suspend/unsuspend).
func (s *Server) syncAccess(ctx context.Context, p *principal, o *store.User) []string {
	var w []string
	if err := s.syncFTP(ctx, p, o); err != nil {
		w = append(w, "ftp: "+err.Error())
	}
	if err := s.syncSSH(ctx, p, o); err != nil {
		w = append(w, "ssh: "+err.Error())
	}
	if err := s.syncMail(ctx, p, o); err != nil {
		w = append(w, "e-mail: "+err.Error())
	}
	if err := s.syncCron(ctx, p, o); err != nil {
		w = append(w, "scheduled jobs: "+err.Error())
	}
	if err := s.syncApps(ctx, p, o); err != nil {
		w = append(w, "applications: "+err.Error())
	}
	return w
}

// ---- FTP ----

func (rt *router) ftpList(w http.ResponseWriter, r *http.Request, p *principal) {
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	accs, err := rt.s.Store.ListFTP(r.Context(), o.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if accs == nil {
		accs = []*store.FTPAccount{}
	}
	writeJSON(w, 200, map[string]any{"accounts": accs, "prefix": o.Username + "_",
		"connection": map[string]any{"host": hostOnly(r), "port": 21, "encryption": "explicit FTPS (TLS required)", "passive_ports": "30000-30100"}})
}

func (rt *router) ftpCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	var req struct {
		Name       string `json:"name"`
		Password   string `json:"password"`
		HomeSubdir string `json:"home_subdir"`
		QuotaMB    int    `json:"quota_mb"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	name := req.Name
	if !strings.HasPrefix(name, o.Username+"_") {
		name = o.Username + "_" + name
	}
	if err := svcspec.FTPUsername(o.Username, name); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := validate.Password(req.Password); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if req.HomeSubdir == "" {
		req.HomeSubdir = "domains"
	}
	sub, err := webspec.ValidateRelDir("home_subdir", req.HomeSubdir)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := validate.IntRange("quota_mb", int64(req.QuotaMB), 0, 1<<20); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if o.PackageID != nil {
		if pkg, err := s.Store.GetPackage(ctx, *o.PackageID); err == nil && pkg.MaxFTP > 0 {
			if n, _ := s.Store.CountRows(ctx, "ftp_accounts", o.ID); int64(n) >= pkg.MaxFTP {
				writeProblem(w, 403, "quota_exceeded", "Quota exceeded", fmt.Sprintf("your package allows %d FTP accounts", pkg.MaxFTP), nil)
				return
			}
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), 10)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	a, err := s.Store.CreateFTP(ctx, store.FTPAccount{UserID: o.ID, Username: name, PasswordHash: string(hash), HomeSubdir: sub, QuotaMB: req.QuotaMB})
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncFTP(ctx, p, o); err != nil {
		_ = s.Store.DeleteFTP(ctx, a.ID)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "ftp.create", "ftp_account", name, "success", nil)
	writeJSON(w, 201, map[string]any{"account": a})
}

func (rt *router) loadFTP(w http.ResponseWriter, r *http.Request, p *principal) (*store.FTPAccount, *store.User) {
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	a, err := rt.s.Store.GetFTP(r.Context(), id)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return nil, nil
	}
	o, err := rt.s.Store.GetUser(r.Context(), a.UserID)
	if err != nil || !rt.can(w, r, p, auth.AccountView, o) {
		if err != nil {
			rt.s.fail(w, r, err, false)
		}
		return nil, nil
	}
	return a, o
}

func (rt *router) ftpPatch(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	a, o := rt.loadFTP(w, r, p)
	if a == nil {
		return
	}
	var req struct {
		Password   *string `json:"password"`
		QuotaMB    *int    `json:"quota_mb"`
		HomeSubdir *string `json:"home_subdir"`
		Status     *string `json:"status"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	old := *a
	if req.Password != nil {
		if err := validate.Password(*req.Password); err != nil {
			s.fail(w, r, err, false)
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(*req.Password), 10)
		if err != nil {
			s.fail(w, r, err, false)
			return
		}
		a.PasswordHash = string(h)
	}
	if req.QuotaMB != nil {
		if err := validate.IntRange("quota_mb", int64(*req.QuotaMB), 0, 1<<20); err != nil {
			s.fail(w, r, err, false)
			return
		}
		a.QuotaMB = *req.QuotaMB
	}
	if req.HomeSubdir != nil {
		sub, err := webspec.ValidateRelDir("home_subdir", *req.HomeSubdir)
		if err != nil {
			s.fail(w, r, err, false)
			return
		}
		a.HomeSubdir = sub
	}
	if req.Status != nil {
		if *req.Status != "active" && *req.Status != "suspended" {
			s.fail(w, r, fmt.Errorf("%w: status must be active or suspended", validate.ErrInvalid), false)
			return
		}
		a.Status = *req.Status
	}
	if err := s.Store.SaveFTP(r.Context(), a); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.syncFTP(r.Context(), p, o); err != nil {
		_ = s.Store.SaveFTP(r.Context(), &old)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "ftp.update", "ftp_account", a.Username, "success", nil)
	writeJSON(w, 200, map[string]any{"account": a})
}

func (rt *router) ftpDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	a, o := rt.loadFTP(w, r, p)
	if a == nil {
		return
	}
	if err := rt.s.Store.DeleteFTP(r.Context(), a.ID); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if err := rt.s.syncFTP(r.Context(), p, o); err != nil {
		_, _ = rt.s.Store.CreateFTP(r.Context(), *a)
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	rt.s.auditLog(r, p, "ftp.delete", "ftp_account", a.Username, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---- SSH keys and shell ----

func (rt *router) sshList(w http.ResponseWriter, r *http.Request, p *principal) {
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	keys, err := rt.s.Store.ListSSHKeys(r.Context(), o.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	allow := false
	if o.PackageID != nil {
		if pkg, err := rt.s.Store.GetPackage(r.Context(), *o.PackageID); err == nil {
			allow = pkg.AllowShell
		}
	}
	writeJSON(w, 200, map[string]any{"keys": keys, "shell": o.ShellAccess, "shell_allowed": allow,
		"connection": map[string]any{"host": hostOnly(r), "port": 22, "user": o.Username, "auth": "public key only"}})
}

func (s *Server) addKey(ctx context.Context, p *principal, o *store.User, label, line string) (int64, *svcspec.Key, error) {
	label = strings.TrimSpace(label)
	if l := len(label); l < 1 || l > 60 {
		return 0, nil, fmt.Errorf("%w: label must be 1-60 characters", validate.ErrInvalid)
	}
	k, err := svcspec.ParseKey(line)
	if err != nil {
		return 0, nil, err
	}
	if n, _ := s.Store.CountRows(ctx, "ssh_keys", o.ID); n >= 20 {
		return 0, nil, fmt.Errorf("%w: at most 20 keys per account", validate.ErrInvalid)
	}
	id, err := s.Store.AddSSHKey(ctx, store.SSHKey{UserID: o.ID, Label: label, PublicKey: k.Line, Fingerprint: k.Fingerprint, Authorized: true})
	if err != nil {
		return 0, nil, err
	}
	if err := s.syncSSH(ctx, p, o); err != nil {
		_ = s.Store.DeleteSSHKey(ctx, o.ID, id)
		return 0, nil, err
	}
	return id, k, nil
}

func (rt *router) sshAdd(w http.ResponseWriter, r *http.Request, p *principal) {
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	var req struct {
		Label     string `json:"label"`
		PublicKey string `json:"public_key"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	id, k, err := rt.s.addKey(r.Context(), p, o, req.Label, req.PublicKey)
	if err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	rt.s.auditLog(r, p, "ssh.key.add", "account", idStr(o.ID), "success", map[string]any{"fingerprint": k.Fingerprint})
	writeJSON(w, 201, map[string]any{"id": id, "fingerprint": k.Fingerprint})
}

// sshGenerate creates an ed25519 key pair; the private key is returned once and never stored.
func (rt *router) sshGenerate(w http.ResponseWriter, r *http.Request, p *principal) {
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	var req struct {
		Label string `json:"label"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	blk, err := ssh.MarshalPrivateKey(priv, "hostrix-"+o.Username)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	id, k, err := rt.s.addKey(r.Context(), p, o, req.Label, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))))
	if err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	rt.s.auditLog(r, p, "ssh.key.generate", "account", idStr(o.ID), "success", map[string]any{"fingerprint": k.Fingerprint})
	writeJSON(w, 201, map[string]any{"id": id, "fingerprint": k.Fingerprint, "private_key": string(pem.EncodeToMemory(blk)),
		"note": "save the private key now: it is not stored and cannot be shown again"})
}

func (rt *router) sshToggle(w http.ResponseWriter, r *http.Request, p *principal) {
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	id, err := pathID(r, "id")
	var req struct {
		Authorized bool `json:"authorized"`
	}
	if err == nil {
		err = readJSON(r, &req)
	}
	if err == nil {
		err = rt.s.Store.SetSSHKeyAuthorized(r.Context(), o.ID, id, req.Authorized)
	}
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if err := rt.s.syncSSH(r.Context(), p, o); err != nil {
		_ = rt.s.Store.SetSSHKeyAuthorized(r.Context(), o.ID, id, !req.Authorized)
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	writeJSON(w, 200, map[string]bool{"authorized": req.Authorized})
}

func (rt *router) sshDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	o := rt.hostingAccount(w, r, p)
	if o == nil {
		return
	}
	id, err := pathID(r, "id")
	if err == nil {
		err = rt.s.Store.DeleteSSHKey(r.Context(), o.ID, id)
	}
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if err := rt.s.syncSSH(r.Context(), p, o); err != nil {
		rt.s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	rt.s.auditLog(r, p, "ssh.key.delete", "account", idStr(o.ID), "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

// shellSet enables or disables jailed shell access. Only the owner's administrator/reseller may do so,
// and only when the package allows it (administrators may override).
func (rt *router) shellSet(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	t := rt.loadTarget(w, r, p, auth.AccountManage)
	if t == nil {
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if req.Mode != "none" && req.Mode != "jailed" {
		s.fail(w, r, fmt.Errorf("%w: mode must be none or jailed", validate.ErrInvalid), false)
		return
	}
	if t.Role != "user" || t.UID == nil {
		s.fail(w, r, fmt.Errorf("%w: only hosting accounts have shell access", validate.ErrInvalid), false)
		return
	}
	if req.Mode == "jailed" && p.User.Role != "admin" {
		allowed := false
		if t.PackageID != nil {
			if pkg, err := s.Store.GetPackage(ctx, *t.PackageID); err == nil {
				allowed = pkg.AllowShell
			}
		}
		if !allowed {
			writeProblem(w, 403, "not_in_package", "Forbidden", "the account's package does not include shell access", nil)
			return
		}
	}
	prev := t.ShellAccess
	if err := s.Store.SetShellAccess(ctx, t.ID, req.Mode); err != nil {
		s.fail(w, r, err, false)
		return
	}
	fresh, _ := s.Store.GetUser(ctx, t.ID)
	if err := s.syncSSH(ctx, p, fresh); err != nil {
		_ = s.Store.SetShellAccess(ctx, t.ID, prev)
		s.fail(w, r, err, p.User.Role == "admin")
		return
	}
	s.auditLog(r, p, "account.shell", "user", idStr(t.ID), "success", map[string]any{"mode": req.Mode})
	writeJSON(w, 200, map[string]string{"shell": req.Mode})
}
