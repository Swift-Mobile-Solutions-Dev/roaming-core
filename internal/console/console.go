// Package console implements roaming-console: one management plane for
// gtp-proxy, diameter-dra and ss7-stp. It wraps the embeddable pkg/webui
// editor with a fleet overview, a cross-protocol dry-run simulator, a
// versioned ETag config-pull server and a persistent audit trail, backed by a
// YAML file (default, no database) or a SQL database.
package console

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/telemetry"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/webui"
)

//go:embed assets
var assetFS embed.FS

// Options configures Start.
type Options struct {
	Listen  string // default 127.0.0.1:8080
	Backend string // BackendYAML (default) or BackendSQL

	ConfigPath string // YAML file (yaml backend)
	// SeedPath is copied to ConfigPath when that file does not exist yet
	// (default: a built-in example using documentation addresses).
	SeedPath  string
	SQLDriver string // "pgx", "mysql" or "sqlite" (sql backend)
	SQLDSN    string // never logged

	// Auth identifies operators (required): static tokens/users, OIDC, or a
	// chain. Use auth.Disabled{} only for loopback development.
	Auth auth.Authenticator
	// PullTokens authorise daemons to fetch configuration. With none, the
	// config-pull endpoints are not served at all.
	PullTokens []PullToken
	// Daemons are scraped for the fleet overview.
	Daemons []Daemon

	// AuditPath is a JSON-lines file receiving every audit entry. Empty
	// keeps the audit log in memory only.
	AuditPath string

	ScrapeTimeout time.Duration // per daemon probe (default 2s)
	ScrapeTTL     time.Duration // fleet cache lifetime (default 5s; 0 disables)
	SyncInterval  time.Duration // reload-metrics sync (default 500ms)
	LogOutput     io.Writer     // default io.Discard
}

// Console is a running roaming-console.
type Console struct {
	Addr  string // resolved listen address
	Store *config.Store[*config.Config]

	opts    Options
	web     *webui.Server
	fleet   *Fleet
	guard   *auth.Guard
	pull    *auth.Guard
	be      *backend
	audit   *auditFile
	metrics *telemetry.Metrics
	srv     *http.Server
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	loginMu sync.Mutex
	logins  map[string]time.Time
}

// Start brings the console up and begins serving. Call Close to stop.
func Start(ctx context.Context, o Options) (*Console, error) {
	if o.Auth == nil {
		return nil, errors.New("console: Auth is required")
	}
	if o.Listen == "" {
		o.Listen = "127.0.0.1:8080"
	}
	if o.Backend == "" {
		o.Backend = BackendYAML
	}
	if o.SyncInterval <= 0 {
		o.SyncInterval = 500 * time.Millisecond
	}
	if o.LogOutput == nil {
		o.LogOutput = io.Discard
	}
	log := logging.New(o.LogOutput, logging.Options{}).Logger

	pullAuth, err := newPullAuth(o.PullTokens)
	if err != nil {
		return nil, err
	}
	fleet, err := NewFleet(o.Daemons, o.ScrapeTimeout, o.ScrapeTTL)
	if err != nil {
		return nil, err
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metrics, err := telemetry.New(reg, "")
	if err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithCancel(ctx)
	c := &Console{Store: config.NewStore[*config.Config](), opts: o, fleet: fleet, metrics: metrics, cancel: cancel, logins: map[string]time.Time{}}
	if o.AuditPath != "" {
		if c.audit, err = openAuditFile(o.AuditPath); err != nil {
			cancel()
			return nil, err
		}
	}
	if c.be, err = startBackend(runCtx, o, c.Store, log); err != nil {
		cancel()
		_ = c.closeAudit()
		return nil, err
	}
	wo := webui.Options{Store: c.Store, Auth: o.Auth, Provider: c.be.provider, Applier: c.be.applier, Logger: log}
	if c.audit != nil {
		wo.AuditSink = c.audit.write
	}
	if c.web, err = webui.New(wo); err != nil {
		_ = c.Close()
		return nil, err
	}
	c.guard = &auth.Guard{Authn: o.Auth, OnDeny: c.onDeny}
	if pullAuth != nil {
		c.pull = &auth.Guard{Authn: pullAuth, OnDeny: c.onDeny}
	}

	ln, err := net.Listen("tcp", o.Listen)
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("console: listen: %w", err)
	}
	c.Addr = ln.Addr().String()
	c.srv = &http.Server{Handler: c.routes(reg), ReadHeaderTimeout: 5 * time.Second}

	st := &syncState{}
	c.syncMetrics(st)
	c.wg.Add(2)
	go func() { defer c.wg.Done(); _ = c.srv.Serve(ln) }()
	go func() {
		defer c.wg.Done()
		t := time.NewTicker(o.SyncInterval)
		defer t.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-t.C:
				c.syncMetrics(st)
			}
		}
	}()
	log.Info("console started", "addr", c.Addr, "backend", o.Backend, "daemons", len(o.Daemons), "pull", c.pull != nil)
	return c, nil
}

func (c *Console) routes(reg prometheus.Gatherer) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", telemetry.MetricsHandler(reg))
	mux.Handle("/healthz", telemetry.HealthHandler())
	mux.Handle("/readyz", telemetry.ReadyHandler(telemetry.Check{Name: "config", Fn: c.ready}))

	if c.pull != nil {
		// A GET pattern also serves HEAD.
		mux.Handle("GET /api/v1/config/{service}", c.pull.Require(auth.Viewer, c.handlePull("")))
		mux.Handle("GET /config.yaml", c.pull.Require(auth.Viewer, c.handlePull("")))
	}
	mux.Handle("GET /api/v1/fleet", c.operator(auth.Viewer, c.handleFleet))
	mux.Handle("POST /api/v1/simulate/cross", c.operator(auth.Viewer, c.handleCrossSim))
	mux.Handle("GET /api/v1/audit/history", c.operator(auth.Admin, c.handleAuditHistory))

	// The existing editor (staging, diff, apply, per-key simulator, in-memory
	// audit) is mounted unchanged under /editor/.
	mux.Handle("/editor/", c.withLogin(http.StripPrefix("/editor", c.web.Handler())))

	sub, err := fs.Sub(assetFS, "assets")
	if err != nil { // programmer error: the embed directive guarantees the dir
		panic(err)
	}
	// Static assets carry no secrets; they are public so a browser can load
	// the page before a token is entered.
	mux.Handle("/", auth.SecurityHeaders(http.FileServerFS(sub)))
	return mux
}

func (c *Console) ready(context.Context) error {
	if c.Store.Load() == nil {
		return errors.New("no configuration loaded")
	}
	if !c.be.provider.Health().Healthy {
		return errors.New("config backend unhealthy")
	}
	return nil
}

// Audit exposes the audit log.
func (c *Console) Audit() *webui.Audit { return c.web.Audit() }

// Close stops serving and releases the backend. It is safe to call twice.
func (c *Console) Close() error {
	c.cancel()
	var err error
	if c.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = c.srv.Shutdown(ctx)
		cancel()
	}
	c.wg.Wait()
	if c.be != nil {
		err = errors.Join(err, c.be.closer())
	}
	return errors.Join(err, c.closeAudit())
}

func (c *Console) closeAudit() error {
	if c.audit == nil {
		return nil
	}
	return c.audit.close()
}

type syncState struct {
	version uint64
	errs    uint64
}

// syncMetrics mirrors store activity into reload metrics.
func (c *Console) syncMetrics(st *syncState) {
	if n := c.Store.Errors(); n > st.errs {
		for ; st.errs < n; st.errs++ {
			c.metrics.ObserveReload(c.opts.Backend, 0, c.Store.LastError())
		}
	}
	if snap := c.Store.Load(); snap != nil && snap.Version != st.version {
		st.version = snap.Version
		c.metrics.ObserveReload(c.opts.Backend, float64(time.Now().Unix()), nil)
	}
}
