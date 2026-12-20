// Package demo wires the roaming-core building blocks into one standalone
// process: a YAML or SQLite config store, the embedded Web Config GUI with
// its dry-run simulator and audit log, shared peer health, PII-masking
// logging and a Prometheus /metrics endpoint. It doubles as the reference for
// docs/INTEGRATION.md.
package demo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/telemetry"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/webui"
)

// Protocol is the metric label value the demo reports peers under.
const Protocol = "demo"

// Options configures Start.
type Options struct {
	Listen  string // listen address (default 127.0.0.1:8080)
	Backend string // BackendYAML (default) or BackendSQLite
	DataDir string // directory holding config.yaml or config.db (required)
	// Token is a static admin bearer token (>= auth.MinTokenLength bytes).
	// When empty the GUI is unauthenticated and, unless AllowRemote is set,
	// only reachable from loopback clients.
	Token       string
	AllowRemote bool
	// SyncInterval is how often snapshot changes are mirrored into peer
	// health and reload metrics (default 500ms).
	SyncInterval time.Duration
	LogOutput    io.Writer // default io.Discard
}

// Demo is a running demo server.
type Demo struct {
	Addr     string // resolved listen address
	Store    *config.Store[*config.Config]
	Registry *peer.Registry
	Metrics  *telemetry.Metrics
	Web      *webui.Server

	source string
	srv    *http.Server
	be     *backend
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// Start brings the whole stack up and begins serving. Call Close to stop.
func Start(ctx context.Context, o Options) (*Demo, error) {
	if o.DataDir == "" {
		return nil, errors.New("demo: DataDir is required")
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
	authn, err := authenticator(o)
	if err != nil {
		return nil, err
	}
	log := logging.New(o.LogOutput, logging.Options{}).Logger

	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metrics, err := telemetry.New(reg, "")
	if err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithCancel(ctx)
	d := &Demo{Store: config.NewStore[*config.Config](), Registry: peer.NewRegistry(), Metrics: metrics, source: o.Backend, cancel: cancel}
	if d.be, err = startBackend(runCtx, o.Backend, o.DataDir, d.Store, log); err != nil {
		cancel()
		return nil, err
	}
	if d.Web, err = webui.New(webui.Options{
		Store: d.Store, Auth: authn, Peers: d.Registry, Provider: d.be.provider,
		Applier: d.be.applier, Logger: log,
	}); err != nil {
		_ = d.Close()
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", telemetry.MetricsHandler(reg))
	mux.Handle("/healthz", telemetry.HealthHandler())
	mux.Handle("/readyz", telemetry.ReadyHandler(telemetry.Check{Name: "config", Fn: d.ready}))
	mux.Handle("/", d.Web.Handler())

	ln, err := net.Listen("tcp", o.Listen)
	if err != nil {
		_ = d.Close()
		return nil, fmt.Errorf("demo: listen: %w", err)
	}
	d.Addr = ln.Addr().String()
	d.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}

	st := &syncState{}
	d.sync(st) // publish initial peer health and reload metrics before serving
	d.wg.Add(2)
	go func() { defer d.wg.Done(); _ = d.srv.Serve(ln) }()
	go func() {
		defer d.wg.Done()
		t := time.NewTicker(o.SyncInterval)
		defer t.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-t.C:
				d.sync(st)
			}
		}
	}()
	log.Info("demo started", "addr", d.Addr, "backend", o.Backend)
	return d, nil
}

func authenticator(o Options) (auth.Authenticator, error) {
	if o.Token == "" {
		return auth.Disabled{AllowRemote: o.AllowRemote}, nil
	}
	return auth.NewStatic([]auth.Token{{Value: o.Token, Subject: "demo-admin", Role: auth.Admin}}, nil)
}

func (d *Demo) ready(context.Context) error {
	if d.Store.Load() == nil {
		return errors.New("no configuration loaded")
	}
	if !d.be.provider.Health().Healthy {
		return errors.New("config backend unhealthy")
	}
	return nil
}

// Close stops serving and releases the backend. It is safe to call twice.
func (d *Demo) Close() error {
	d.cancel()
	var err error
	if d.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = d.srv.Shutdown(ctx)
		cancel()
	}
	d.wg.Wait()
	return errors.Join(err, d.be.closer())
}
