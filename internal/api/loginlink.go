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
	scopeLogin         = "login"         // API token scope that may create sign-in links
	loginLinkTTL       = 2 * time.Minute // unless a signed-in user asks for longer
	loginLinkMaxMins   = 365 * 24 * 60
	linkSessionTTL     = 30 * time.Minute // a provider signed in as a customer
	loginLinkUIPath    = "/login-link"
	loginLinkMinSecret = 32
)

// linkExpiry is the expiry shown to callers: null for a link without one.
func linkExpiry(at string) *string {
	if at == store.LoginLinkNever {
		return nil
	}
	return &at
}

// loginURLCreate makes a one-time link that signs the browser in as a customer. It is how a
// billing system offers "open my control panel" without knowing the customer's password. A customer
// may also make one for themselves, from their own signed-in session only: a session is more than
// an API token may do. The session a link opens cannot make further links or change credentials.
func (rt *router) loginURLCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	ctx := r.Context()
	id, err := pathID(r, "id")
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	var t *store.User
	if p.User.Role == "user" && id == p.User.ID {
		if p.Token != nil {
			writeProblem(w, 403, "token_not_allowed", "Forbidden", "a sign-in link to your own account needs a signed-in session", nil)
			return
		}
		t = p.User
	} else if t = rt.loadTarget(w, r, p, auth.AccountManage); t == nil {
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
	var req struct {
		ExpiresInMinutes *int `json:"expires_in_minutes"` // omitted: 2 minutes; 0: never
	}
	if r.ContentLength != 0 {
		if err := readJSON(r, &req); err != nil {
			s.fail(w, r, err, false)
			return
		}
	}
	expires := store.Format(time.Now().Add(loginLinkTTL))
	if m := req.ExpiresInMinutes; m != nil {
		if *m < 0 || *m > loginLinkMaxMins {
			writeProblem(w, 422, "validation", "Validation failed", "expires_in_minutes must be 0 (never) or 1-525600", nil)
			return
		}
		// a lasting link would outlive the API token that made it
		if p.Token != nil && (*m == 0 || time.Duration(*m)*time.Minute > loginLinkTTL) {
			writeProblem(w, 403, "token_not_allowed", "Forbidden", "links that last longer than 2 minutes need a signed-in session", nil)
			return
		}
		expires = store.LoginLinkNever
		if *m > 0 {
			expires = store.Format(time.Now().Add(time.Duration(*m) * time.Minute))
		}
	}
	secret := crypto.RandomToken(32)
	hash := crypto.SHA256Hex(secret)
	if err := s.Store.CreateLoginLink(ctx, store.LoginLink{TokenHash: hash, UserID: t.ID,
		CreatedBy: p.User.ID, ExpiresAt: expires}); err != nil {
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "account.login_url", "user", idStr(t.ID), "success", map[string]any{"expires_at": linkExpiry(expires)})
	// the secret is in the fragment: browsers never send it to a server, so it reaches no access log
	writeJSON(w, 201, map[string]any{"id": hash, "url": base + loginLinkUIPath + "#" + secret, "expires_at": linkExpiry(expires)})
}

// loginURLList shows the caller's unused links to an account. The addresses themselves are not
// kept; the id only serves to delete one.
func (rt *router) loginURLList(w http.ResponseWriter, r *http.Request, p *principal) {
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	links, err := rt.s.Store.ListLoginLinks(r.Context(), id, p.User.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	out := []map[string]any{}
	for _, l := range links {
		out = append(out, map[string]any{"id": l.TokenHash, "expires_at": linkExpiry(l.ExpiresAt)})
	}
	writeJSON(w, 200, map[string]any{"links": out})
}

// loginURLDelete withdraws the caller's unused links to an account (or one, with ?link=id), for
// one sent to the wrong place. Only the caller's own links are touched, so no further right over the account is needed.
func (rt *router) loginURLDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	id, err := pathID(r, "id")
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	n, err := rt.s.Store.DeleteLoginLinks(r.Context(), id, p.User.ID, r.URL.Query().Get("link"))
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if n > 0 {
		rt.s.auditLog(r, p, "account.login_url_delete", "user", idStr(id), "success", map[string]any{"links": n})
	}
	writeJSON(w, 200, map[string]int64{"deleted": n})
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
	// the maker must still be allowed to: the link may have waited a long time
	by, err := s.Store.GetUser(ctx, l.CreatedBy)
	if err != nil || by.Status != "active" || (by.ID != u.ID && !auth.Can(by, auth.AccountManage, u)) {
		deny()
		return
	}
	if by.ID != u.ID && by.Role == "reseller" {
		if lim, err := s.Store.GetResellerLimits(ctx, by.ID); err != nil || !lim.CanImpersonate {
			deny()
			return
		}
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
