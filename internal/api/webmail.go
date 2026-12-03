package api

import (
	"context"
	"net"
	"net/http"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
)

// webmailPort is where the installer publishes Roundcube.
const webmailPort = "2095"

func (s *Server) webmailEnabled(ctx context.Context) bool {
	return s.Store.GetSetting(ctx, "webmail.enabled", "0") == "1"
}

func webmailURL(r *http.Request) string {
	return "https://" + net.JoinHostPort(hostOnly(r), webmailPort) + "/"
}

// webmailInstallStatus asks the agent about an installation of webmail and switches it on once it
// has finished.
func (s *Server) webmailInstallStatus(ctx context.Context, p *principal) (proto.WebmailStatusResult, error) {
	var res proto.WebmailStatusResult
	if err := s.Agent.Call(ctx, proto.ActWebmailStatus, p.actor(), struct{}{}, &res); err != nil {
		return res, err
	}
	if res.State == "done" && !s.webmailEnabled(ctx) {
		if err := s.Store.SetSetting(ctx, "webmail.enabled", "1"); err != nil {
			return res, err
		}
	}
	return res, nil
}

// webmailWorking reports whether webmail is installed and nothing is left to do: an upgrade that
// could not set it up again leaves it switched on, and the administrator must be able to retry.
func (s *Server) webmailWorking(ctx context.Context, st proto.WebmailStatusResult) bool {
	return s.webmailEnabled(ctx) && (st.State == "done" || st.State == "")
}

// mayOpenWebmail reports whether this session may open mailboxes of the account with one click:
// only the account itself, signed in to the panel and not impersonated.
func mayOpenWebmail(p *principal, o *store.User) bool {
	return p.User.ID == o.ID && p.Session != nil && p.Session.ImpersonatorID == nil && o.Status == "active"
}

// webmailView is what the e-mail page learns about webmail.
func (s *Server) webmailView(r *http.Request, p *principal, o *store.User) map[string]any {
	ctx := r.Context()
	if s.mailEnabled(ctx) && !s.webmailEnabled(ctx) { // an install may have finished since
		_, _ = s.webmailInstallStatus(ctx, p)
	}
	on := s.webmailEnabled(ctx)
	return map[string]any{"available": on, "url": webmailURL(r), "one_click": on && mayOpenWebmail(p, o)}
}

// mailboxWebmail hands the owner of a mailbox a single-use token that signs the browser in to
// webmail.
func (rt *router) mailboxWebmail(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	b, o := rt.loadMailbox(w, r, p)
	if b == nil {
		return
	}
	if p.Session != nil && p.Session.ImpersonatorID != nil {
		writeProblem(w, 403, "impersonation", "Forbidden", "not available while impersonating", nil)
		return
	}
	if !mayOpenWebmail(p, o) {
		s.auditLog(r, p, "webmail.login", "mailbox", idStr(b.ID), "denied", nil)
		writeProblem(w, 403, "forbidden", "Forbidden", "only the account that owns the mailbox can open it, while it is active", nil)
		return
	}
	if !s.webmailEnabled(ctx) {
		writeProblem(w, 409, "webmail_unavailable", "Conflict", "webmail is not installed on this system", nil)
		return
	}
	if b.Status != "active" {
		writeProblem(w, 409, "conflict", "Conflict", "this mailbox is suspended", nil)
		return
	}
	var out proto.WebmailLoginResult
	if err := s.Agent.Call(ctx, proto.ActWebmailLogin, p.actor(), proto.WebmailLoginArgs{Owner: owner(o), Address: b.Address}, &out); err != nil {
		s.auditLog(r, p, "webmail.login", "mailbox", idStr(b.ID), "error", map[string]any{"address": b.Address})
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "webmail.login", "mailbox", idStr(b.ID), "success", map[string]any{"address": b.Address})
	// the token is POSTed by the browser to webmail (never put in a URL)
	writeJSON(w, 200, map[string]any{"url": webmailURL(r) + "?_task=login", "token": out.Token, "expires_in": out.ExpiresIn})
}

func (rt *router) serverWebmail(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	st, err := rt.s.webmailInstallStatus(r.Context(), p)
	if err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	writeJSON(w, 200, map[string]any{"installed": rt.s.webmailWorking(r.Context(), st), "supported": st.Supported,
		"state": st.State, "message": st.Message})
}

// serverWebmailInstall adds webmail, under the same rules as installing the mail server.
func (rt *router) serverWebmailInstall(w http.ResponseWriter, r *http.Request, p *principal) {
	if !rt.can(w, r, p, auth.ServerManage, nil) {
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if p.Session.ImpersonatorID != nil {
		writeProblem(w, 403, "impersonation", "Forbidden", "not allowed while impersonating", nil)
		return
	}
	if ok, _ := auth.Verify(req.Password, p.User.PasswordHash); !ok {
		rt.s.auditLog(r, p, "webmail.install", "server", "webmail", "denied", nil)
		writeProblem(w, 403, "invalid_credentials", "Invalid credentials", "your password is wrong", nil)
		return
	}
	if !rt.needMail(w, r) {
		return
	}
	st, err := rt.s.webmailInstallStatus(r.Context(), p)
	if err != nil {
		rt.s.fail(w, r, err, true)
		return
	}
	if rt.s.webmailWorking(r.Context(), st) {
		writeProblem(w, 409, "conflict", "Conflict", "webmail is already installed", nil)
		return
	}
	if err := rt.s.Agent.Call(r.Context(), proto.ActWebmailInstall, p.actor(), struct{}{}, nil); err != nil {
		rt.s.auditLog(r, p, "webmail.install", "server", "webmail", "error", map[string]any{"error": err.Error()})
		rt.s.fail(w, r, err, true)
		return
	}
	rt.s.auditLog(r, p, "webmail.install", "server", "webmail", "success", nil)
	writeJSON(w, 202, map[string]string{"status": "queued"})
}
