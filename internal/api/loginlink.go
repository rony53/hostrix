package api

import (
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/store"
)

const (
	scopeLogin         = "login" // API token scope that may create sign-in links
	loginLinkTTL       = 2 * time.Minute
	linkSessionTTL     = 30 * time.Minute // a provider signed in as a customer
	loginLinkUIPath    = "/login-link"
	loginLinkMinSecret = 32
)

// loginURLCreate makes a one-time link that signs the browser in as a customer. It is how a
// billing system offers "open my control panel" without knowing the customer's password.
func (rt *router) loginURLCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	t := rt.loadTarget(w, r, p, auth.AccountManage)
	if t == nil {
		return
	}
	if p.User.Role == "reseller" {
		lim, err := s.Store.GetResellerLimits(ctx, p.User.ID)
		if err != nil || !lim.CanImpersonate {
			s.auditLog(r, p, "account.login_url", "user", idStr(t.ID), "denied", nil)
			writeProblem(w, 403, "forbidden", "Forbidden", "your reseller account may not sign in as customers", nil)
			return
		}
	}
	if t.Role != "user" {
		writeProblem(w, 422, "validation", "Validation failed", "sign-in links are only for customer accounts", nil)
		return
	}
	if t.Status != "active" {
		writeProblem(w, 409, "conflict", "Conflict", "the account is not active", nil)
		return
	}
	base, ok := userPanelURL(r.Host, s.Cfg.API.UserListen)
	if !ok {
		writeProblem(w, 422, "validation", "Validation failed", "call the panel by its host name or IP address", nil)
		return
	}
	secret := crypto.RandomToken(32)
	expires := store.Format(time.Now().Add(loginLinkTTL))
	if err := s.Store.CreateLoginLink(ctx, store.LoginLink{TokenHash: crypto.SHA256Hex(secret), UserID: t.ID,
		CreatedBy: p.User.ID, ExpiresAt: expires}); err != nil {
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "account.login_url", "user", idStr(t.ID), "success", nil)
	// the secret is in the fragment: browsers never send it to a server, so it reaches no access log
	writeJSON(w, 201, map[string]any{"url": base + loginLinkUIPath + "#" + secret, "expires_at": expires})
}

// userPanelURL is the address of the customer panel on the host the caller used.
func userPanelURL(requestHost, userListen string) (string, bool) {
	host := requestHost
	if h, _, err := net.SplitHostPort(requestHost); err == nil {
		host = h
	}
	if !reCSPHost.MatchString(host) && net.ParseIP(host) == nil {
		return "", false
	}
	_, port, err := net.SplitHostPort(userListen)
	if err != nil {
		return "", false
	}
	return "https://" + net.JoinHostPort(host, port), true
}

// loginLinkUse exchanges the secret of a link for a session. It works once.
func (rt *router) loginLinkUse(w http.ResponseWriter, r *http.Request) {
	s := rt.s
	ctx := r.Context()
	if !sameOrigin(r) { // another site must not be able to sign a visitor in
		writeProblem(w, 403, "csrf", "Forbidden", "cross-origin request refused", nil)
		return
	}
	if ok, wait := s.loginIP.Allow(clientIP(r)); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeProblem(w, 429, "rate_limited", "Too many attempts", "try again later", nil)
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	deny := func() {
		writeProblem(w, 401, "invalid_link", "Invalid link", "this sign-in link has expired or was already used", nil)
	}
	if len(req.Token) < loginLinkMinSecret {
		deny()
		return
	}
	l, err := s.Store.TakeLoginLink(ctx, crypto.SHA256Hex(req.Token))
	if err != nil || store.ParseTime(l.ExpiresAt).Before(time.Now()) {
		deny()
		return
	}
	u, err := s.Store.GetUser(ctx, l.UserID)
	if err != nil || u.Status != "active" || u.Role != "user" {
		deny()
		return
	}
	by, err := s.Store.GetUser(ctx, l.CreatedBy)
	if err != nil || !auth.Can(by, auth.AccountManage, u) {
		deny()
		return
	}
	token, csrf, err := rt.newSession(r, u, false, &by.ID, linkSessionTTL)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	setSessionCookie(w, rt.sessionCookie(), token, linkSessionTTL)
	s.auditLog(r, &principal{User: u, Session: &store.Session{ImpersonatorID: &by.ID}}, "auth.login_link", "user", idStr(u.ID), "success", nil)
	writeJSON(w, 200, map[string]any{"user": u, "csrf_token": csrf})
}
