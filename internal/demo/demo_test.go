package demo_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/internal/demo"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/testkit"
)

const token = "demo-test-token-0123456789"

type client struct {
	t    *testing.T
	base string
	http *http.Client
}

func (c *client) do(method, path string, body any, out any) int {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			c.t.Fatalf("%s %s: decode: %v", method, path, err)
		}
	}
	return resp.StatusCode
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestEndToEnd boots the demo server and walks the whole control-plane
// workflow over HTTP for each config backend.
func TestEndToEnd(t *testing.T) {
	for _, backend := range []string{demo.BackendYAML, demo.BackendSQLite} {
		t.Run(backend, func(t *testing.T) { endToEnd(t, backend) })
	}
}

func endToEnd(t *testing.T, backend string) {
	dir := t.TempDir()
	var logs bytes.Buffer
	d, err := demo.Start(context.Background(), demo.Options{
		Listen: "127.0.0.1:0", Backend: backend, DataDir: dir, Token: token,
		SyncInterval: 20 * time.Millisecond, LogOutput: &logs,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	c := &client{t: t, base: "http://" + d.Addr, http: &http.Client{Timeout: 5 * time.Second}}

	// Probes and the seeded configuration.
	if code := c.do("GET", "/healthz", nil, nil); code != 200 {
		t.Fatalf("healthz = %d", code)
	}
	if code := c.do("GET", "/readyz", nil, nil); code != 200 {
		t.Fatalf("readyz = %d", code)
	}
	var cur struct {
		Version uint64
		Config  config.Config
	}
	if code := c.do("GET", "/api/v1/config", nil, &cur); code != 200 || len(cur.Config.Peers) != 3 {
		t.Fatalf("config: code=%d peers=%d", code, len(cur.Config.Peers))
	}

	// Stage and apply an update that routes a new test PLMN to peer-b.
	next := cur.Config
	next.Routes.IMSI = append(append([]config.Route(nil), next.Routes.IMSI...),
		config.Route{Match: "00102", Peer: "peer-b", Name: "e2e-plmn"})
	if code := c.do("PUT", "/api/v1/staged", next, nil); code != 200 {
		t.Fatalf("stage = %d", code)
	}
	if code := c.do("POST", "/api/v1/staged/apply", nil, nil); code != 200 {
		t.Fatalf("apply = %d", code)
	}

	// Hot reload: the new snapshot is live and persisted by the backend.
	eventually(t, "hot reload", func() bool {
		s := d.Store.Load()
		if s == nil || s.Version <= cur.Version {
			return false
		}
		for _, r := range s.Value.Routes.IMSI {
			if r.Name == "e2e-plmn" {
				return true
			}
		}
		return false
	})
	if backend == demo.BackendYAML {
		raw, err := os.ReadFile(filepath.Join(dir, "config.yaml"))
		if err != nil || !strings.Contains(string(raw), "e2e-plmn") {
			t.Fatalf("yaml file not updated: %v", err)
		}
	}

	// Dry-run route lookup against the active config (test IMSI).
	var sim struct {
		Target string
		IMSI   struct {
			Matched bool
			Winner  struct{ Name, Peer string }
		}
	}
	if code := c.do("POST", "/api/v1/simulate", map[string]string{"imsi": "001020000000001"}, &sim); code != 200 {
		t.Fatalf("simulate = %d", code)
	}
	if !sim.IMSI.Matched || sim.IMSI.Winner.Peer != "peer-b" || sim.IMSI.Winner.Name != "e2e-plmn" {
		t.Fatalf("unexpected simulation result: %+v", sim)
	}

	// Audit log records the stage and apply by the authenticated actor.
	var aud struct {
		Entries []struct{ Actor, Action, Outcome string }
	}
	if code := c.do("GET", "/api/v1/audit", nil, &aud); code != 200 {
		t.Fatalf("audit = %d", code)
	}
	seen := map[string]bool{}
	for _, e := range aud.Entries {
		if e.Actor == "demo-admin" && e.Outcome == "ok" {
			seen[e.Action] = true
		}
	}
	if !seen["stage"] || !seen["apply"] {
		t.Fatalf("audit missing stage/apply entries: %+v", aud.Entries)
	}

	// /metrics reflects the reload and peer health and is PII free.
	var exp testkit.Exposition
	eventually(t, "reload metric", func() bool {
		exp = testkit.ScrapeURL(t, nil, "http://"+d.Addr+"/metrics")
		v, _ := exp.Value("roaming_config_reloads_total", map[string]string{"source": backend, "result": "success"})
		return v >= 2
	})
	testkit.AssertMetricsExposed(t, exp, testkit.SuiteMetrics...)
	testkit.AssertMetricsPIIFree(t, exp)
	if v, ok := exp.Value("roaming_peer_up", map[string]string{"protocol": demo.Protocol, "peer": "peer-b"}); !ok || v != 1 {
		t.Fatalf("peer_up{peer-b} = %v, %v", v, ok)
	}

	// Nothing the demo logged may contain raw secrets or the test IMSI's MSIN.
	testkit.AssertNoLeak(t, logs.String(), token, "0000001")
}

// TestConformance runs the testkit contract checks against the demo.
func TestConformance(t *testing.T) {
	dir := t.TempDir()
	d, err := demo.Start(context.Background(), demo.Options{
		Listen: "127.0.0.1:0", DataDir: dir, SyncInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()

	path := filepath.Join(dir, "config.yaml")
	reload := func(_ context.Context, cfg *config.Config) error {
		raw, err := yaml.Marshal(cfg)
		if err != nil {
			return err
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, raw, 0o600); err != nil {
			return err
		}
		return os.Rename(tmp, path)
	}
	base := *d.Store.Load().Value
	a, b := base, base
	a.Modes = map[string]bool{"maintenance": true}
	b.Modes = map[string]bool{"maintenance": false}
	testkit.AssertReloadAtomic(t, d.Store, reload, []*config.Config{&a, &b}, testkit.ReloadOptions{Iterations: 6})

	invalid := base
	invalid.Peers = []config.Peer{{Name: "dup", Address: "192.0.2.1:1"}, {Name: "dup", Address: "192.0.2.2:1"}}
	testkit.AssertInvalidReloadRejected(t, d.Store, reload, &invalid, testkit.ReloadOptions{RejectWait: 3 * time.Second})
}
