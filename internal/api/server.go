// Package api is the unprivileged HTTP layer: routing, authentication, authorisation and
// validation. It never touches the system directly; privileged work goes through agentclient.
package api

import (
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/hostrix/hostrix/internal/agentclient"
	"github.com/hostrix/hostrix/internal/audit"
	"github.com/hostrix/hostrix/internal/auth"
	"github.com/hostrix/hostrix/internal/config"
	"github.com/hostrix/hostrix/internal/crypto"
	"github.com/hostrix/hostrix/internal/store"
	"github.com/hostrix/hostrix/internal/sysinfo"
)

// Deps are the collaborators of the API. Tests inject fakes for Agent and a cheap hash cost.
type Deps struct {
	Store   *store.Store
	Audit   *audit.Log
	Agent   agentclient.Caller
	Key     crypto.Key
	Cfg     config.Config
	Sampler *sysinfo.Sampler
	Log     *slog.Logger
	UI      fs.FS // embedded web/dist (may be nil in tests)
	Hash    auth.Params
	Issuer  CertIssuer // ACME client (nil = certificate issuance unavailable)
}

type Server struct {
	Deps
	loginIP   *auth.Limiter
	loginUser *auth.Limiter
	php       phpCache
	certMu    sync.Mutex // one request for the server's own certificate at a time
	busy      sync.Map   // accounts with a backup or restore in progress
	features  sync.Map   // account id -> *sync.Mutex: one change of forwarders and the like at a time

	usageLocks sync.Map // account id -> *sync.Mutex: one usage measurement at a time

	deployMu  sync.Mutex
	deploying map[int64]bool // running Git deployments; true = run once more afterwards
	bg        sync.WaitGroup // deployments started by webhooks
	hookIP    *auth.Limiter
}

func New(d Deps) *Server {
	if d.Log == nil {
		d.Log = slog.Default()
	}
	if d.Hash.Memory == 0 {
		d.Hash = auth.DefaultParams
	}
	return &Server{Deps: d, loginIP: auth.NewLimiter(30, time.Minute), loginUser: auth.NewLimiter(10, time.Minute),
		hookIP: auth.NewLimiter(60, time.Minute)}
}

// Listener kinds decide which roles may sign in on a port.
const (
	KindAdmin = "admin" // :2087 admin, reseller (and user, as in WHM)
	KindUser  = "user"  // :2083 user only
)

// Handler builds the full HTTP handler for one listener kind.
func (s *Server) Handler(kind string) http.Handler {
	mux := http.NewServeMux()
	h := &router{s: s, kind: kind, mux: mux}
	h.routes()
	return chain(mux, recoverMW(s.Log), requestIDMW, s.securityHeadersMW, bodyLimitMW(1<<20))
}

// ListenAndServe runs both panel ports until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	cert, err := certReloader(s.Cfg.API.TLSCert, s.Cfg.API.TLSKey)
	if err != nil {
		return err
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cert}
	mk := func(addr, kind string) *http.Server {
		return &http.Server{Addr: addr, Handler: s.Handler(kind), TLSConfig: tlsCfg,
			ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second,
			IdleTimeout: 120 * time.Second, MaxHeaderBytes: 1 << 16}
	}
	servers := []*http.Server{mk(s.Cfg.API.AdminListen, KindAdmin), mk(s.Cfg.API.UserListen, KindUser)}
	errc := make(chan error, len(servers))
	for _, srv := range servers {
		go func(srv *http.Server) {
			s.Log.Info("panel listening", "addr", srv.Addr)
			ln, err := net.Listen("tcp", srv.Addr)
			if err != nil {
				errc <- err
				return
			}
			errc <- srv.ServeTLS(redirectPlainHTTP(ln), "", "")
		}(srv)
	}
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(shutdown)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
