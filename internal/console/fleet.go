package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
)

// Daemon is a managed service whose admin endpoint the console scrapes.
type Daemon struct {
	Name     string // one of Services
	AdminURL string // base URL, for example http://192.0.2.10:9100
	// Token is an optional bearer token sent to the daemon's admin endpoint.
	Token string
}

// Defaults for the fleet scraper.
const (
	defaultScrapeTimeout = 2 * time.Second
	defaultScrapeTTL     = 5 * time.Second
	maxScrapeBody        = 4 << 20
)

// PeerStatus is one peer as reported by a daemon.
type PeerStatus struct {
	Name   string  `json:"name"`
	Status string  `json:"status"`
	RTTMs  float64 `json:"rtt_ms"`
}

// MetricsSummary is a digest of a daemon's Prometheus /metrics.
type MetricsSummary struct {
	PeersUp          int     `json:"peers_up"`
	PeersTotal       int     `json:"peers_total"`
	LookupHits       float64 `json:"lookup_hits"`
	LookupMisses     float64 `json:"lookup_misses"`
	SecurityDrops    float64 `json:"security_drops"`
	RateLimitDrops   float64 `json:"ratelimit_drops"`
	ConfigReloadErrs float64 `json:"config_reload_errors"`
}

// DaemonStatus is the fleet view of one daemon. Each probe degrades
// independently: an unreachable daemon yields State "unreachable" and a
// per-probe Error rather than failing the whole response.
type DaemonStatus struct {
	Name      string            `json:"name"`
	Endpoint  string            `json:"endpoint"` // host:port only, never credentials or paths
	State     string            `json:"state"`    // healthy, degraded, unreachable or unconfigured
	CheckedAt time.Time         `json:"checked_at"`
	LatencyMs float64           `json:"latency_ms"`
	Peers     []PeerStatus      `json:"peers"`
	Metrics   *MetricsSummary   `json:"metrics,omitempty"`
	Errors    map[string]string `json:"errors,omitempty"` // probe -> short reason
}

// Fleet scrapes daemons concurrently and caches the result briefly so many
// browsers polling the UI do not multiply the load on the daemons.
type Fleet struct {
	daemons []Daemon
	client  *http.Client
	ttl     time.Duration
	now     func() time.Time

	mu   sync.Mutex
	at   time.Time
	last []DaemonStatus
}

// NewFleet validates daemons and builds a scraper. Every entry must name a
// known service and carry an absolute http(s) URL.
func NewFleet(daemons []Daemon, timeout, ttl time.Duration) (*Fleet, error) {
	if timeout <= 0 {
		timeout = defaultScrapeTimeout
	}
	if ttl < 0 {
		ttl = defaultScrapeTTL
	}
	seen := map[string]bool{}
	for _, d := range daemons {
		if !knownService(d.Name) {
			return nil, fmt.Errorf("console: unknown daemon %q", d.Name)
		}
		if seen[d.Name] {
			return nil, fmt.Errorf("console: duplicate daemon %q", d.Name)
		}
		seen[d.Name] = true
		u, err := url.Parse(d.AdminURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("console: daemon %q: admin url must be absolute http(s)", d.Name)
		}
	}
	return &Fleet{
		daemons: daemons, ttl: ttl, now: time.Now,
		client: &http.Client{
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Status returns one entry per service in Services order. Services without a
// configured daemon are reported as "unconfigured".
func (f *Fleet) Status(ctx context.Context) []DaemonStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.last != nil && f.now().Sub(f.at) < f.ttl {
		return f.last
	}
	byName := make(map[string]DaemonStatus, len(f.daemons))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, d := range f.daemons {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st := f.probe(ctx, d)
			mu.Lock()
			byName[d.Name] = st
			mu.Unlock()
		}()
	}
	wg.Wait()
	out := make([]DaemonStatus, 0, len(Services))
	for _, name := range Services {
		st, ok := byName[name]
		if !ok {
			st = DaemonStatus{Name: name, State: "unconfigured", CheckedAt: f.now().UTC(), Peers: []PeerStatus{}}
		}
		out = append(out, st)
	}
	f.last, f.at = out, f.now()
	return out
}

func (f *Fleet) probe(ctx context.Context, d Daemon) DaemonStatus {
	start := time.Now()
	u, _ := url.Parse(d.AdminURL)
	st := DaemonStatus{Name: d.Name, Endpoint: u.Host, CheckedAt: f.now().UTC(), Peers: []PeerStatus{}, Errors: map[string]string{}}

	var wg sync.WaitGroup
	var mu sync.Mutex
	run := func(name string, fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(); err != nil {
				mu.Lock()
				st.Errors[name] = reason(err)
				mu.Unlock()
			}
		}()
	}
	run("health", func() error { return f.get(ctx, d, "/healthz", func(io.Reader) error { return nil }) })
	run("peers", func() error {
		return f.get(ctx, d, "/api/v1/peers", func(r io.Reader) error {
			var v struct {
				Peers []PeerStatus `json:"peers"`
			}
			if err := json.NewDecoder(r).Decode(&v); err != nil {
				return errors.New("malformed response")
			}
			mu.Lock()
			st.Peers = v.Peers
			mu.Unlock()
			return nil
		})
	})
	run("metrics", func() error {
		return f.get(ctx, d, "/metrics", func(r io.Reader) error {
			sum, err := summarize(r)
			if err != nil {
				return err
			}
			mu.Lock()
			st.Metrics = sum
			mu.Unlock()
			return nil
		})
	})
	wg.Wait()

	st.LatencyMs = float64(time.Since(start)) / float64(time.Millisecond)
	switch {
	case st.Errors["health"] != "":
		st.State = "unreachable"
	case len(st.Errors) > 0 || peersDown(st.Peers):
		st.State = "degraded"
	default:
		st.State = "healthy"
	}
	if len(st.Errors) == 0 {
		st.Errors = nil
	}
	return st
}

func peersDown(ps []PeerStatus) bool {
	for _, p := range ps {
		if p.Status != "up" {
			return true
		}
	}
	return false
}

// get issues one authenticated GET and hands a size-limited body to fn.
func (f *Fleet) get(ctx context.Context, d Daemon, path string, fn func(io.Reader) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(d.AdminURL, "/")+path, nil)
	if err != nil {
		return err
	}
	if d.Token != "" {
		req.Header.Set("Authorization", "Bearer "+d.Token)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	return fn(io.LimitReader(resp.Body, maxScrapeBody))
}

// reason reduces an error to a short, URL-free label safe to show in the UI.
func reason(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timeout"
	case strings.HasPrefix(err.Error(), "http "), err.Error() == "malformed response":
		return err.Error()
	case strings.Contains(err.Error(), "parse"), strings.Contains(err.Error(), "metrics"):
		return "malformed metrics"
	}
	return "unreachable"
}

func summarize(r io.Reader) (*MetricsSummary, error) {
	var p expfmt.TextParser
	fams, err := p.TextToMetricFamilies(r)
	if err != nil {
		return nil, errors.New("malformed metrics")
	}
	s := &MetricsSummary{}
	for _, m := range fams["roaming_peer_up"].GetMetric() {
		s.PeersTotal++
		if m.GetGauge().GetValue() >= 1 {
			s.PeersUp++
		}
	}
	for _, m := range fams["roaming_routing_lookups_total"].GetMetric() {
		if labelValue(m, "result") == "hit" {
			s.LookupHits += m.GetCounter().GetValue()
		} else {
			s.LookupMisses += m.GetCounter().GetValue()
		}
	}
	s.SecurityDrops = sumCounter(fams["roaming_security_drops_total"])
	s.RateLimitDrops = sumCounter(fams["roaming_ratelimit_drops_total"])
	s.ConfigReloadErrs = sumCounter(fams["roaming_config_reload_errors_total"])
	return s, nil
}

func sumCounter(f *dto.MetricFamily) (t float64) {
	for _, m := range f.GetMetric() {
		t += m.GetCounter().GetValue()
	}
	return t
}

func labelValue(m *dto.Metric, name string) string {
	for _, l := range m.GetLabel() {
		if l.GetName() == name {
			return l.GetValue()
		}
	}
	return ""
}
