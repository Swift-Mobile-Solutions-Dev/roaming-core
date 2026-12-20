package console

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const fakeMetrics = `# TYPE roaming_peer_up gauge
roaming_peer_up{protocol="gtp",peer="peer-a"} 1
roaming_peer_up{protocol="gtp",peer="peer-b"} 0
# TYPE roaming_routing_lookups_total counter
roaming_routing_lookups_total{protocol="gtp",result="hit"} 7
roaming_routing_lookups_total{protocol="gtp",result="miss"} 3
# TYPE roaming_security_drops_total counter
roaming_security_drops_total{protocol="gtp",reason="allowlist"} 2
# TYPE roaming_config_reload_errors_total counter
roaming_config_reload_errors_total{source="http"} 1
`

// fakeDaemon serves the admin endpoints a daemon exposes. Requests must carry
// the expected bearer token.
func fakeDaemon(t *testing.T, token string, peers string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	guard := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+token {
				http.Error(w, "no", http.StatusUnauthorized)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("/healthz", guard(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) }))
	mux.HandleFunc("/api/v1/peers", guard(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(peers)) }))
	mux.HandleFunc("/metrics", guard(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(fakeMetrics)) }))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestFleetAggregation(t *testing.T) {
	const tok = "daemon-token-0123456789"
	healthy := fakeDaemon(t, tok, `{"peers":[{"name":"peer-a","status":"up","rtt_ms":1.5}]}`)
	partial := fakeDaemon(t, tok, `{"peers":[{"name":"peer-b","status":"down","rtt_ms":0}]}`)
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close() // connection refused

	f, err := NewFleet([]Daemon{
		{Name: "gtp-proxy", AdminURL: healthy.URL, Token: tok},
		{Name: "diameter-dra", AdminURL: partial.URL, Token: tok},
		{Name: "ss7-stp", AdminURL: deadURL, Token: tok},
	}, time.Second, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := f.Status(context.Background())
	if len(got) != len(Services) {
		t.Fatalf("want %d daemons, got %d", len(Services), len(got))
	}
	by := map[string]DaemonStatus{}
	for _, d := range got {
		by[d.Name] = d
	}
	if g := by["gtp-proxy"]; g.State != "healthy" || len(g.Peers) != 1 || g.Metrics == nil || g.Metrics.PeersUp != 1 || g.Metrics.PeersTotal != 2 ||
		g.Metrics.LookupHits != 7 || g.Metrics.LookupMisses != 3 || g.Metrics.SecurityDrops != 2 || g.Metrics.ConfigReloadErrs != 1 {
		t.Errorf("gtp-proxy: %+v", g)
	}
	if d := by["diameter-dra"]; d.State != "degraded" {
		t.Errorf("diameter-dra with a down peer should be degraded: %+v", d)
	}
	s := by["ss7-stp"]
	if s.State != "unreachable" || s.Errors["health"] == "" || s.Peers == nil {
		t.Errorf("ss7-stp should degrade gracefully: %+v", s)
	}
	if b, _ := json.Marshal(s); strings.Contains(string(b), "http://") {
		t.Errorf("status leaks the full URL: %s", b)
	}
}

func TestFleetWrongTokenAndUnconfigured(t *testing.T) {
	d := fakeDaemon(t, "right-token-0123456789", `{"peers":[]}`)
	f, err := NewFleet([]Daemon{{Name: "gtp-proxy", AdminURL: d.URL, Token: "wrong-token-0123456789"}}, time.Second, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := f.Status(context.Background())
	if got[0].State != "unreachable" || got[0].Errors["health"] != "http 401" {
		t.Errorf("%+v", got[0])
	}
	for _, d := range got[1:] {
		if d.State != "unconfigured" {
			t.Errorf("missing daemons must be reported: %+v", got[1:])
		}
	}
}

func TestFleetSlowDaemonTimesOut(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	f, _ := NewFleet([]Daemon{{Name: "ss7-stp", AdminURL: slow.URL}}, 100*time.Millisecond, 0)
	start := time.Now()
	got := f.Status(context.Background())
	if time.Since(start) > 2*time.Second || got[2].Errors["health"] != "timeout" {
		t.Errorf("slow daemon: %v %+v", time.Since(start), got[2])
	}
}

func TestFleetCache(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			hits++
		}
		_, _ = w.Write([]byte(`{"peers":[]}`))
	}))
	defer srv.Close()
	f, _ := NewFleet([]Daemon{{Name: "gtp-proxy", AdminURL: srv.URL}}, time.Second, time.Hour)
	f.Status(context.Background())
	f.Status(context.Background())
	if hits != 1 {
		t.Fatalf("cache should absorb the second call, probes=%d", hits)
	}
}

func TestFleetAPI(t *testing.T) {
	d := fakeDaemon(t, "daemon-token-0123456789", `{"peers":[{"name":"peer-a","status":"up","rtt_ms":1}]}`)
	_, base := startConsole(t, func(o *Options) {
		o.Daemons = []Daemon{{Name: "gtp-proxy", AdminURL: d.URL, Token: "daemon-token-0123456789"}}
	})
	resp, body := do(t, "GET", base+"/api/v1/fleet", viewerTok, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	var out struct {
		Daemons []DaemonStatus `json:"daemons"`
	}
	if err := json.Unmarshal(body, &out); err != nil || len(out.Daemons) != len(Services) || out.Daemons[0].State != "healthy" {
		t.Fatalf("%v %s", err, body)
	}
}

func TestNewFleetValidation(t *testing.T) {
	for name, ds := range map[string][]Daemon{
		"unknown":   {{Name: "x", AdminURL: "http://192.0.2.1"}},
		"duplicate": {{Name: "gtp-proxy", AdminURL: "http://192.0.2.1"}, {Name: "gtp-proxy", AdminURL: "http://192.0.2.2"}},
		"bad url":   {{Name: "gtp-proxy", AdminURL: "ftp://192.0.2.1"}},
	} {
		if _, err := NewFleet(ds, 0, 0); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestParsers(t *testing.T) {
	ds, err := ParseDaemons([]string{"gtp-proxy=http://192.0.2.10:9100"}, "t")
	if err != nil || len(ds) != 1 || ds[0].Token != "t" {
		t.Fatalf("%v %+v", err, ds)
	}
	if _, err := ParseDaemons([]string{"nourl"}, ""); err == nil {
		t.Error("expected error")
	}
	pt, _ := ParsePullTokens("gtp-proxy=aaa, bbb,")
	if len(pt) != 2 || pt[0].Service != "gtp-proxy" || pt[1].Service != "" || pt[1].Value != "bbb" {
		t.Errorf("%+v", pt)
	}
	rm, err := ParseRoleMap("noc=viewer,root=admin")
	if err != nil || len(rm) != 2 {
		t.Errorf("%v %v", err, rm)
	}
	if _, err := ParseRoleMap("x=superuser"); err == nil {
		t.Error("expected error")
	}
}
