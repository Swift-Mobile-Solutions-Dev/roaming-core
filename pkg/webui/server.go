// Package webui provides an embeddable web configuration GUI and JSON REST
// API: live peer health, staged configuration editing with diff preview and
// atomic validate-and-apply, a dry-run route lookup simulator and a change
// audit log. Mount Server.Handler on any admin listener or run it standalone.
package webui

import (
	"embed"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
)

//go:embed assets
var assetFS embed.FS

// HealthSource reports backend health (satisfied by every config.Provider).
type HealthSource interface{ Health() config.Health }

// Options configures a Server.
type Options struct {
	// Store holds the active configuration (required).
	Store *config.Store[*config.Config]
	// Auth identifies callers (required). Use auth.Disabled{} explicitly for
	// localhost/dev; it fails closed for non-loopback clients.
	Auth auth.Authenticator
	// Peers supplies live peer health (optional).
	Peers *peer.Registry
	// Provider supplies backend health (optional).
	Provider HealthSource
	// Applier persists changes. Nil makes the server read-only.
	Applier Applier
	// Logger receives audit events (optional).
	Logger *slog.Logger
	// AuditCapacity bounds the in-memory audit ring (default 1000).
	AuditCapacity int
	// AuditSink receives every audit entry for external persistence.
	AuditSink func(Entry)
	// Now overrides the clock (tests).
	Now func() time.Time
}

type staged struct {
	cfg         *config.Config
	baseVersion uint64
	by          string
	at          time.Time
}

// Server serves the UI and API.
type Server struct {
	opts  Options
	guard *auth.Guard
	audit *Audit
	mux   *http.ServeMux

	mu     sync.Mutex // guards staged and serialises apply
	staged *staged
}

// New validates opts and builds a Server.
func New(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, errors.New("webui: Store is required")
	}
	if opts.Auth == nil {
		return nil, errors.New("webui: Auth is required (use auth.Disabled{} for dev)")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	s := &Server{opts: opts, mux: http.NewServeMux()}
	s.audit = newAudit(opts.AuditCapacity, opts.Logger, opts.AuditSink, opts.Now)
	challenge := `Bearer realm="roaming-core"`
	if st, ok := opts.Auth.(*auth.Static); ok && st.HasBasic() {
		challenge = `Basic realm="roaming-core", charset="UTF-8"`
	}
	s.guard = &auth.Guard{Authn: opts.Auth, Challenge: challenge, OnDeny: s.onDeny}
	s.routes()
	return s, nil
}

// Handler returns the HTTP handler. To mount under a prefix use
// http.StripPrefix; the UI uses relative URLs and works from any prefix
// (serve it with a trailing slash).
func (s *Server) Handler() http.Handler { return auth.SecurityHeaders(s.mux) }

// Audit exposes the audit log (for embedding daemons).
func (s *Server) Audit() *Audit { return s.audit }

// Writable reports whether the backend accepts changes.
func (s *Server) Writable() bool { return s.opts.Applier != nil }

func (s *Server) onDeny(r *http.Request, p *auth.Principal, status int) {
	e := Entry{Action: "access", Outcome: OutcomeDenied, Remote: remoteHost(r),
		Summary: r.Method + " " + r.URL.Path + " -> " + http.StatusText(status), Actor: "unauthenticated", Role: auth.None.String()}
	if p != nil {
		e.Actor, e.Role = p.Subject, p.Role.String()
	}
	s.audit.Record(e)
}

func remoteHost(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// route wraps h with authentication, the minimum role, and CSRF protection.
func (s *Server) route(min auth.Role, h http.HandlerFunc) http.Handler {
	return s.guard.Require(min, auth.CSRF(h))
}

func (s *Server) routes() {
	m := s.mux
	const v1 = "/api/v1/"
	m.Handle("GET "+v1+"whoami", s.route(auth.Viewer, s.handleWhoami))
	m.Handle("GET "+v1+"status", s.route(auth.Viewer, s.handleStatus))
	m.Handle("GET "+v1+"peers", s.route(auth.Viewer, s.handlePeers))
	m.Handle("GET "+v1+"config", s.route(auth.Viewer, s.handleConfig))
	m.Handle("GET "+v1+"staged", s.route(auth.Viewer, s.handleGetStaged))
	m.Handle("GET "+v1+"staged/diff", s.route(auth.Viewer, s.handleDiff))
	m.Handle("PUT "+v1+"staged", s.route(auth.Operator, s.handlePutStaged))
	m.Handle("DELETE "+v1+"staged", s.route(auth.Operator, s.handleDiscard))
	m.Handle("POST "+v1+"staged/apply", s.route(auth.Operator, s.handleApply))
	m.Handle("POST "+v1+"simulate", s.route(auth.Viewer, s.handleSimulate))
	m.Handle("GET "+v1+"audit", s.route(auth.Admin, s.handleAudit))
	m.Handle("GET "+v1, s.route(auth.Viewer, func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "unknown endpoint")
	}))

	sub, err := fs.Sub(assetFS, "assets")
	if err != nil { // programmer error: the embed directive guarantees the dir
		panic(err)
	}
	static := http.FileServerFS(sub)
	m.Handle("GET /", s.route(auth.Viewer, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		static.ServeHTTP(w, r)
	}))
}
