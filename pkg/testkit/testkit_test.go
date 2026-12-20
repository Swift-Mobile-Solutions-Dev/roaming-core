package testkit_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/telemetry"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/testkit"
)

// fakeT records failures so negative paths can be asserted.
type fakeT struct {
	mu     sync.Mutex
	errors []string
	fatal  bool
}

func (f *fakeT) Helper() {}
func (f *fakeT) Errorf(format string, args ...any) {
	f.mu.Lock()
	f.errors = append(f.errors, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}
func (f *fakeT) Fatalf(format string, args ...any) {
	f.Errorf(format, args...)
	f.fatal = true
}
func (f *fakeT) failed() bool { return len(f.errors) > 0 }

func mkCfg(addr, match string) *config.Config {
	return &config.Config{
		Peers:     []config.Peer{{Name: "peer-a", Address: addr}},
		Routes:    config.Routes{IMSI: []config.Route{{Match: match, Peer: "peer-a"}}},
		Allowlist: config.AllowlistConfig{CIDRs: []string{"192.0.2.0/24"}},
	}
}

func seeded(t *testing.T) *config.Store[*config.Config] {
	t.Helper()
	st := config.NewStore[*config.Config]()
	if _, err := st.Update(mkCfg("192.0.2.10:3868", "00101"), []byte("seed")); err != nil {
		t.Fatal(err)
	}
	return st
}

// storeReloader publishes straight into the store, as a synchronous provider.
func storeReloader(st *config.Store[*config.Config]) testkit.Reloader {
	return func(_ context.Context, c *config.Config) error {
		_, err := st.Update(c, []byte(fmt.Sprint(c.Routes)))
		return err
	}
}

func TestAssertReloadAtomicPasses(t *testing.T) {
	st := seeded(t)
	variants := []*config.Config{mkCfg("192.0.2.11:3868", "00102"), mkCfg("192.0.2.12:3868", "00103")}
	testkit.AssertReloadAtomic(t, st, storeReloader(st), variants, testkit.ReloadOptions{Iterations: 10})
}

func TestAssertReloadAtomicDetectsTornSnapshot(t *testing.T) {
	st := seeded(t)
	variants := []*config.Config{mkCfg("192.0.2.11:3868", "00102"), mkCfg("192.0.2.12:3868", "00103")}
	// A buggy reloader that briefly publishes a half-applied config.
	torn := func(ctx context.Context, c *config.Config) error {
		mix := mkCfg(c.Peers[0].Address, "99999") // new peers, stale/unknown routes
		if _, err := st.Update(mix, []byte("torn")); err != nil {
			return err
		}
		return storeReloader(st)(ctx, c)
	}
	f := &fakeT{}
	testkit.AssertReloadAtomic(f, st, torn, variants, testkit.ReloadOptions{Iterations: 50})
	if !f.failed() {
		t.Fatal("expected a torn snapshot to be detected")
	}
}

func TestAssertReloadAtomicNeedsVariants(t *testing.T) {
	f := &fakeT{}
	testkit.AssertReloadAtomic(f, seeded(t), nil, []*config.Config{mkCfg("192.0.2.11:3868", "1")})
	if !f.fatal {
		t.Fatal("expected fatal for <2 variants")
	}
}

func TestInvalidReloadRejected(t *testing.T) {
	st := seeded(t)
	invalid := &config.Config{Peers: []config.Peer{{Name: "", Address: "192.0.2.1:1"}}}
	testkit.AssertInvalidReloadRejected(t, st, storeReloader(st), invalid)

	// A reloader that swallows the invalid config without telemetry fails.
	f := &fakeT{}
	silent := func(context.Context, *config.Config) error { return nil }
	testkit.AssertInvalidReloadRejected(f, st, silent, invalid)
	if !f.failed() {
		t.Fatal("expected silent drop to be flagged")
	}

	// A reloader that replaces the snapshot with invalid data fails too.
	f = &fakeT{}
	bad := func(context.Context, *config.Config) error {
		_, _ = st.Update(mkCfg("192.0.2.99:3868", "00109"), []byte("x"))
		return errors.New("reported but applied")
	}
	testkit.AssertInvalidReloadRejected(f, st, bad, invalid)
	if !f.failed() {
		t.Fatal("expected replaced snapshot to be flagged")
	}
}

func TestAssertLogsMasked(t *testing.T) {
	testkit.AssertLogsMasked(t, func(w io.Writer) *slog.Logger {
		return logging.New(w, logging.Options{}).Logger
	})

	f := &fakeT{}
	testkit.AssertLogsMasked(f, func(w io.Writer) *slog.Logger { return slog.New(slog.NewJSONHandler(w, nil)) })
	if !f.failed() {
		t.Fatal("plain slog handler must fail the masking contract")
	}
	f = &fakeT{}
	testkit.AssertLogsMasked(f, func(io.Writer) *slog.Logger { return slog.New(slog.NewJSONHandler(io.Discard, nil)) })
	if !f.failed() {
		t.Fatal("dropped records must fail")
	}
}

func TestMetricsExposure(t *testing.T) {
	reg := prometheus.NewRegistry()
	m, err := telemetry.New(reg, "")
	if err != nil {
		t.Fatal(err)
	}
	h := telemetry.NewMux(reg)

	f := &fakeT{}
	testkit.AssertMetricsExposed(f, testkit.Scrape(t, h, "/metrics"), testkit.SuiteMetrics...)
	if !f.failed() {
		t.Fatal("unobserved vectors must be reported missing")
	}

	m.ObserveReload("yaml", 1700000000, nil)
	m.PeerUp.WithLabelValues("gtp", "peer-a").Set(1)
	exp := testkit.Scrape(t, h, "/metrics")
	testkit.AssertMetricsExposed(t, exp, testkit.SuiteMetrics...)
	testkit.AssertMetricsPIIFree(t, exp)
	if v, ok := exp.Value("roaming_peer_up", map[string]string{"peer": "peer-a"}); !ok || v != 1 {
		t.Fatalf("peer_up = %v, %v", v, ok)
	}
	if f := exp["roaming_config_reloads_total"]; f.Type != "counter" || f.Help == "" {
		t.Fatalf("unexpected family %+v", f)
	}
}

func TestMetricsPIIDetection(t *testing.T) {
	exp, err := testkit.ParseExposition(strings.NewReader(
		"# TYPE x_total counter\n" +
			"x_total{imsi=\"a\"} 1\n" +
			"x_total{peer=\"001010123456789\"} 2\n" +
			"x_total{peer=\"he said \\\"hi\\\", ok\"} 3 1700000000\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := exp["x_total"].Samples[2].Labels["peer"]; got != `he said "hi", ok` {
		t.Fatalf("label unescape = %q", got)
	}
	f := &fakeT{}
	testkit.AssertMetricsPIIFree(f, exp)
	if len(f.errors) != 2 {
		t.Fatalf("want 2 findings, got %v", f.errors)
	}
	if _, err := testkit.ParseExposition(strings.NewReader("broken{")); err == nil {
		t.Fatal("expected parse error")
	}
}
