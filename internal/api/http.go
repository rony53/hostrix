package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"runtime/debug"
	"strconv"

	"github.com/hostrix/hostrix/internal/proto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/validate"
)

type middleware func(http.Handler) http.Handler

func chain(h http.Handler, mws ...middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

type ctxKey int

const keyReqID ctxKey = 1

func requestIDMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		id := hex.EncodeToString(b)
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyReqID, id)))
	})
}

func recoverMW(log *slog.Logger) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if v := recover(); v != nil {
					log.Error("panic in handler", "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
					writeProblem(w, http.StatusInternalServerError, "internal", "Internal error", "", nil)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

var reCSPHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)

// formAction lists where the panel's forms may submit: itself, plus phpMyAdmin and webmail on the
// same host but their own ports (sign-on tokens are POSTed there). The Host header is only used
// when it is a plain hostname or IPv4 address, so it cannot add directives to the policy.
func formAction(requestHost string, ports ...string) string {
	host := requestHost
	if h, _, err := net.SplitHostPort(requestHost); err == nil {
		host = h
	}
	out := "'self'"
	if !reCSPHost.MatchString(host) {
		return out
	}
	for _, p := range ports {
		if n, err := strconv.Atoi(p); err == nil && n >= 1 && n <= 65535 {
			out += " https://" + host + ":" + p
		}
	}
	return out
}

func (s *Server) securityHeadersMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pmaPort := s.Store.GetSetting(r.Context(), "pma.port", "2096")
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		// Scripts stay 'self' only. 'unsafe-inline' is for STYLES (the Monaco editor injects style
		// elements and attributes at runtime); blob: workers are Monaco's language/editor workers.
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
			"img-src 'self' data:; font-src 'self' data:; worker-src 'self' blob:; connect-src 'self'; "+
			"frame-ancestors 'none'; base-uri 'none'; form-action "+formAction(r.Host, pmaPort, webmailPort)+"; object-src 'none'")
		next.ServeHTTP(w, r)
	})
}

func bodyLimitMW(n int64) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, n)
			next.ServeHTTP(w, r)
		})
	}
}

// ---- JSON helpers ----

type fieldErr struct {
	Field  string `json:"field"`
	Detail string `json:"detail"`
}

type problem struct {
	Type   string     `json:"type"`
	Title  string     `json:"title"`
	Status int        `json:"status"`
	Code   string     `json:"code"`
	Detail string     `json:"detail,omitempty"`
	Errors []fieldErr `json:"errors,omitempty"`
	// AdminPort is set when an administrator signs in on the customer port.
	AdminPort string `json:"admin_port,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeProblem emits RFC 9457 problem+json.
func writeProblem(w http.ResponseWriter, status int, code, title, detail string, errs []fieldErr) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problem{Type: "urn:hostrix:error:" + code, Title: title, Status: status, Code: code, Detail: detail, Errors: errs})
}

// readJSON strictly decodes a request body.
func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%w: request body required", validate.ErrInvalid)
		}
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return fmt.Errorf("%w: request body too large", validate.ErrInvalid)
		}
		return fmt.Errorf("%w: %w", validate.ErrInvalid, err)
	}
	if dec.More() {
		return fmt.Errorf("%w: trailing data after JSON body", validate.ErrInvalid)
	}
	return nil
}

func pathID(r *http.Request, name string) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		return 0, store.ErrNotFound
	}
	return id, nil
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// fail maps domain errors to HTTP problems. isAdmin controls whether tool output is exposed.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error, isAdmin bool) {
	var pe *proto.Error
	switch {
	case errors.Is(err, validate.ErrInvalid):
		writeProblem(w, http.StatusUnprocessableEntity, "validation", "Validation failed", err.Error(), nil)
	case errors.Is(err, store.ErrNotFound):
		writeProblem(w, http.StatusNotFound, "not_found", "Not found", "", nil)
	case errors.Is(err, store.ErrConflict):
		writeProblem(w, http.StatusConflict, "conflict", "Conflict", "resource already exists or is still in use", nil)
	case errors.As(err, &pe):
		status := http.StatusBadGateway
		switch pe.Code {
		case proto.CodeInvalid:
			status = http.StatusUnprocessableEntity
		case proto.CodeConflict:
			status = http.StatusConflict
		case proto.CodeNotFound:
			status = http.StatusNotFound
		case proto.CodeForbidden:
			status = http.StatusForbidden
		}
		detail := pe.Message
		if isAdmin && pe.Detail != "" {
			detail += ": " + pe.Detail
		}
		writeProblem(w, status, "agent_"+pe.Code, "System operation failed", detail, nil)
	default:
		id, _ := r.Context().Value(keyReqID).(string)
		s.Log.Error("request failed", "request_id", id, "path", r.URL.Path, "err", err)
		if isAgentDown(err) {
			writeProblem(w, http.StatusServiceUnavailable, "agent_unavailable", "System agent unavailable", "", nil)
			return
		}
		writeProblem(w, http.StatusInternalServerError, "internal", "Internal error", "request id "+id, nil)
	}
}

func isAgentDown(err error) bool {
	var ne net.Error
	var oe *net.OpError
	return errors.As(err, &ne) || errors.As(err, &oe) || (err != nil && len(err.Error()) >= 17 && err.Error()[:17] == "agent unavailable")
}
