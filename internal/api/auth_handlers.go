package api

import (
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hostrix/hostrix/internal/audit"
	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

type loginReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTP     string `json:"totp"`
}

func totpAAD(id int64) []byte { return []byte("users.totp:" + strconv.FormatInt(id, 10)) }

// login authenticates a user. Responses for unknown user, wrong password and locked account
// are identical (401) so the endpoint cannot be used to enumerate accounts.
func (rt *router) login(w http.ResponseWriter, r *http.Request) {
	s := rt.s
	ctx := r.Context()
	var req loginReq
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	ip := clientIP(r)
	if ok, wait := s.loginIP.Allow(ip); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeProblem(w, 429, "rate_limited", "Too many attempts", "try again later", nil)
		return
	}
	if ok, wait := s.loginUser.Allow(strings.ToLower(req.Username)); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeProblem(w, 429, "rate_limited", "Too many attempts", "try again later", nil)
		return
	}
	deny := func(u *store.User) {
		name := req.Username
		if len(name) > 64 {
			name = name[:64]
		}
		s.Store.AddLoginAttempt(ctx, name, ip, false)
		// Fail2ban reads this line (see fwspec.Fail2banPanelFilter): only the address, nothing the visitor typed
		s.Log.Warn("panel sign-in failed", "ip", ip)
		_ = s.Audit.Write(ctx, audit.Entry{ActorName: name, IP: ip, Action: "auth.login", Outcome: "denied"}) // nil-safe
		writeProblem(w, 401, "invalid_credentials", "Invalid credentials", "invalid username or password, or the account is temporarily locked", nil)
	}

	u, err := s.Store.GetUserByUsername(ctx, req.Username)
	if err != nil { // unknown user: burn equivalent time
		_, _ = auth.Verify(req.Password, auth.DummyHash)
		deny(nil)
		return
	}
	pwOK, _ := auth.Verify(req.Password, u.PasswordHash)
	locked := u.LockedUntil != nil && store.ParseTime(*u.LockedUntil).After(time.Now())
	maxFails, _ := strconv.Atoi(s.Store.GetSetting(ctx, "auth.max_failed_logins", "5"))
	lockMin, _ := strconv.Atoi(s.Store.GetSetting(ctx, "auth.lockout_minutes", "15"))
	lockUntil := store.Format(time.Now().Add(time.Duration(lockMin) * time.Minute))
	if !pwOK || locked {
		if !locked {
			_ = s.Store.RecordLoginResult(ctx, u.ID, false, maxFails, lockUntil)
		}
		deny(u)
		return
	}
	// password correct from here on
	if u.Status != "active" {
		writeProblem(w, 403, "account_suspended", "Account suspended", "contact your hosting provider", nil)
		return
	}
	if rt.kind == KindUser && u.Role != "user" {
		s.writeWrongPort(w)
		return
	}
	if u.TOTPEnabled {
		if req.TOTP == "" {
			writeProblem(w, 401, "totp_required", "Two-factor code required", "", nil)
			return
		}
		if !rt.checkSecondFactor(r, u, req.TOTP) {
			_ = s.Store.RecordLoginResult(ctx, u.ID, false, maxFails, lockUntil)
			deny(u)
			return
		}
	}
	_ = s.Store.RecordLoginResult(ctx, u.ID, true, maxFails, "")
	token, csrf, err := rt.newSession(r, u, u.TOTPEnabled, nil, s.sessionTTL())
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	setSessionCookie(w, rt.sessionCookie(), token, s.sessionTTL())
	s.Store.AddLoginAttempt(ctx, u.Username, ip, true)
	s.auditLog(r, &principal{User: u}, "auth.login", "user", strconv.FormatInt(u.ID, 10), "success", nil)
	writeJSON(w, 200, map[string]any{"user": u, "csrf_token": csrf})
}

// checkSecondFactor verifies a TOTP code (single-use per step) or a one-time recovery code.
func (rt *router) checkSecondFactor(r *http.Request, u *store.User, code string) bool {
	s := rt.s
	ctx := r.Context()
	if strings.Contains(code, "-") { // recovery code format XXXXX-XXXXX
		ok, _ := s.Store.UseRecoveryCode(ctx, u.ID, crypto.SHA256Hex(code))
		return ok
	}
	if len(u.TOTPSecretEnc) == 0 {
		return false
	}
	secret, err := s.Key.Open(u.TOTPSecretEnc, totpAAD(u.ID))
	if err != nil {
		s.Log.Error("totp secret decrypt failed", "user", u.ID)
		return false
	}
	step, ok := auth.VerifyTOTP(string(secret), code, time.Now())
	if !ok {
		return false
	}
	fresh, err := s.Store.AdvanceTOTPStep(ctx, u.ID, step)
	return err == nil && fresh
}

func (s *Server) sessionTTL() time.Duration {
	return time.Duration(s.Cfg.Security.SessionMinutes) * time.Minute
}

func (rt *router) newSession(r *http.Request, u *store.User, mfa bool, impersonator *int64, ttl time.Duration) (token, csrf string, err error) {
	token = crypto.RandomToken(32)
	csrf = crypto.RandomToken(24)
	ua := r.UserAgent()
	if len(ua) > 200 {
		ua = ua[:200]
	}
	err = rt.s.Store.CreateSession(r.Context(), store.Session{
		IDHash: crypto.SHA256Hex(token), UserID: u.ID, CSRFSecret: csrf, IP: clientIP(r), UserAgent: ua, MFAPassed: mfa,
		ImpersonatorID: impersonator, ExpiresAt: store.Format(time.Now().Add(ttl)),
	})
	return
}

func setSessionCookie(w http.ResponseWriter, name, token string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: token, Path: "/", MaxAge: int(ttl.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

func clearSessionCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

func (rt *router) logout(w http.ResponseWriter, r *http.Request, p *principal) {
	_ = rt.s.Store.DeleteSession(r.Context(), p.Session.IDHash)
	clearSessionCookie(w, rt.sessionCookie())
	rt.s.auditLog(r, p, "auth.logout", "user", strconv.FormatInt(p.User.ID, 10), "success", nil)
	writeJSON(w, 200, map[string]string{"status": "signed_out"})
}

func (rt *router) me(w http.ResponseWriter, r *http.Request, p *principal) {
	out := map[string]any{"user": p.User}
	if p.User.PackageID != nil { // customers see the limits of their own plan (and only theirs)
		if pkg, err := rt.s.Store.GetPackage(r.Context(), *p.User.PackageID); err == nil {
			out["package"] = pkg
		}
	}
	if p.Session != nil {
		out["csrf_token"] = p.Session.CSRFSecret
		out["impersonating"] = p.Session.ImpersonatorID != nil
	}
	writeJSON(w, 200, out)
}

func (rt *router) changePassword(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if p.Session.ImpersonatorID != nil {
		writeProblem(w, 403, "impersonation", "Forbidden", "not allowed while impersonating", nil)
		return
	}
	if ok, _ := auth.Verify(req.Current, p.User.PasswordHash); !ok {
		s.auditLog(r, p, "auth.password.change", "user", strconv.FormatInt(p.User.ID, 10), "denied", nil)
		writeProblem(w, 403, "invalid_credentials", "Invalid credentials", "current password is wrong", nil)
		return
	}
	if err := validate.Password(req.New); err != nil {
		s.fail(w, r, err, false)
		return
	}
	hash, err := auth.Hash(req.New, s.Hash)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.Store.SetPassword(r.Context(), p.User.ID, hash); err != nil {
		s.fail(w, r, err, false)
		return
	}
	_ = s.Store.DeleteUserSessions(r.Context(), p.User.ID) // sign out everywhere
	clearSessionCookie(w, rt.sessionCookie())
	s.auditLog(r, p, "auth.password.change", "user", strconv.FormatInt(p.User.ID, 10), "success", nil)
	writeJSON(w, 200, map[string]string{"status": "password_changed_sign_in_again"})
}

func (rt *router) totpEnroll(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	if p.User.TOTPEnabled {
		writeProblem(w, 409, "conflict", "Conflict", "two-factor authentication is already enabled", nil)
		return
	}
	secret := auth.NewTOTPSecret()
	enc, err := s.Key.Seal([]byte(secret), totpAAD(p.User.ID))
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if err := s.Store.SetTOTPSecret(r.Context(), p.User.ID, enc); err != nil {
		s.fail(w, r, err, false)
		return
	}
	brand := s.Store.GetSetting(r.Context(), "brand.name", "Hostrix")
	writeJSON(w, 200, map[string]string{"secret": secret, "otpauth_url": auth.OTPAuthURL(brand, p.User.Username, secret)})
}

func (rt *router) totpVerify(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	var req struct {
		Code string `json:"code"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if p.User.TOTPEnabled || len(p.User.TOTPSecretEnc) == 0 {
		writeProblem(w, 409, "conflict", "Conflict", "start enrollment first, or 2FA is already enabled", nil)
		return
	}
	secret, err := s.Key.Open(p.User.TOTPSecretEnc, totpAAD(p.User.ID))
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	step, ok := auth.VerifyTOTP(string(secret), req.Code, time.Now())
	if !ok {
		writeProblem(w, 422, "invalid_code", "Invalid code", "the code did not match; check your device clock", nil)
		return
	}
	if err := s.Store.EnableTOTP(r.Context(), p.User.ID, step); err != nil {
		s.fail(w, r, err, false)
		return
	}
	plain, hashes := auth.NewRecoveryCodes(10)
	if err := s.Store.ReplaceRecoveryCodes(r.Context(), p.User.ID, hashes); err != nil {
		s.fail(w, r, err, false)
		return
	}
	// links made before two-factor was on would still skip it
	if _, err := s.Store.DeleteLoginLinks(r.Context(), p.User.ID, p.User.ID, ""); err != nil {
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "auth.totp.enable", "user", strconv.FormatInt(p.User.ID, 10), "success", nil)
	writeJSON(w, 200, map[string]any{"enabled": true, "recovery_codes": plain})
}

func (rt *router) totpDisable(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	var req struct {
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if ok, _ := auth.Verify(req.Password, p.User.PasswordHash); !ok {
		writeProblem(w, 403, "invalid_credentials", "Invalid credentials", "password is wrong", nil)
		return
	}
	if err := s.Store.DisableTOTP(r.Context(), p.User.ID); err != nil {
		s.fail(w, r, err, false)
		return
	}
	_ = s.Store.ReplaceRecoveryCodes(r.Context(), p.User.ID, nil)
	s.auditLog(r, p, "auth.totp.disable", "user", strconv.FormatInt(p.User.ID, 10), "success", nil)
	writeJSON(w, 200, map[string]bool{"enabled": false})
}

// ---- API tokens ----

func (rt *router) tokenList(w http.ResponseWriter, r *http.Request, p *principal) {
	ts, err := rt.s.Store.ListAPITokens(r.Context(), p.User.ID)
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	if ts == nil {
		ts = []*store.APIToken{}
	}
	writeJSON(w, 200, map[string]any{"tokens": ts})
}

func (rt *router) tokenCreate(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	var req struct {
		Name          string   `json:"name"`
		Scopes        []string `json:"scopes"`
		ExpiresInDays int      `json:"expires_in_days"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, r, err, false)
		return
	}
	if l := len(strings.TrimSpace(req.Name)); l < 1 || l > 60 {
		s.fail(w, r, validate.IntRange("name length", int64(l), 1, 60), false)
		return
	}
	if len(req.Scopes) == 0 {
		req.Scopes = []string{"read"}
	}
	for _, sc := range req.Scopes {
		if sc != "read" && sc != "write" && (sc != scopeLogin || p.User.Role == "user") {
			detail := "scopes must be read and/or write"
			if p.User.Role != "user" {
				detail += " and/or login"
			} else if sc == scopeLogin {
				detail = "the login scope is for administrators and resellers"
			}
			writeProblem(w, 422, "validation", "Validation failed", detail, nil)
			return
		}
	}
	if req.ExpiresInDays < 0 || req.ExpiresInDays > 3650 {
		writeProblem(w, 422, "validation", "Validation failed", "expires_in_days must be 0-3650", nil)
		return
	}
	raw := "hx_" + crypto.RandomToken(32)
	t := store.APIToken{UserID: p.User.ID, Name: req.Name, TokenHash: crypto.SHA256Hex(raw), Prefix: raw[:11], Scopes: jsonArray(req.Scopes)}
	enc, err := s.Key.Seal([]byte(raw), apiTokenAAD(p.User.ID, t.TokenHash))
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	t.TokenEnc = enc
	if req.ExpiresInDays > 0 {
		e := store.Format(time.Now().AddDate(0, 0, req.ExpiresInDays))
		t.ExpiresAt = &e
	}
	id, err := s.Store.CreateAPIToken(r.Context(), t)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "token.create", "api_token", strconv.FormatInt(id, 10), "success", map[string]any{"name": req.Name})
	writeJSON(w, 201, map[string]any{"id": id, "token": raw, "note": "keep this token secret; you can copy it again from the panel"})
}

func apiTokenAAD(userID int64, hash string) []byte {
	return []byte("api_tokens:" + strconv.FormatInt(userID, 10) + ":" + hash)
}

// tokenReveal hands the owner a token again. The route takes only the owner's own signed-in
// session: a token must never be able to read another one, which may have more rights.
func (rt *router) tokenReveal(w http.ResponseWriter, r *http.Request, p *principal) {
	s := rt.s
	id, err := pathID(r, "id")
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	hash, enc, err := s.Store.APITokenCopy(r.Context(), id, p.User.ID)
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	if len(enc) == 0 {
		writeProblem(w, 409, "not_recoverable", "Conflict", "this token was made before copies were kept; create a new one", nil)
		return
	}
	raw, err := s.Key.Open(enc, apiTokenAAD(p.User.ID, hash))
	if err != nil {
		s.fail(w, r, err, false)
		return
	}
	s.auditLog(r, p, "token.reveal", "api_token", strconv.FormatInt(id, 10), "success", nil)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]string{"token": string(raw)})
}

func (rt *router) tokenDelete(w http.ResponseWriter, r *http.Request, p *principal) {
	id, err := pathID(r, "id")
	if err == nil {
		err = rt.s.Store.DeleteAPIToken(r.Context(), id, p.User.ID)
	}
	if err != nil {
		rt.s.fail(w, r, err, false)
		return
	}
	rt.s.auditLog(r, p, "token.delete", "api_token", strconv.FormatInt(id, 10), "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func jsonArray(v []string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, s := range v {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Quote(s))
	}
	b.WriteByte(']')
	return b.String()
}

// writeWrongPort answers a correct password on the wrong port, saying which port to use.
func (s *Server) writeWrongPort(w http.ResponseWriter) {
	_, port, _ := net.SplitHostPort(s.Cfg.API.AdminListen)
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(problem{Type: "urn:hostrix:error:wrong_port", Title: "Forbidden", Status: http.StatusForbidden,
		Code: "wrong_port", Detail: "administrators and resellers must use the admin port", AdminPort: port})
}
