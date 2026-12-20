// Package telemetry provides shared Prometheus metric primitives and standard
// /metrics, /healthz and /readyz HTTP handlers for the roaming suite.
package telemetry

import "github.com/prometheus/client_golang/prometheus"

// DefaultNamespace prefixes all metric names.
const DefaultNamespace = "roaming"

// Metrics holds the suite-wide collectors. Label "protocol" is one of
// gtp, diameter, ss7 (free-form); "peer" must be a bounded set of configured
// peer names, never subscriber identifiers.
type Metrics struct {
	ConfigReloads      *prometheus.CounterVec // source, result
	ConfigReloadErrors *prometheus.CounterVec // source
	ConfigLastReload   *prometheus.GaugeVec   // source (unix seconds)
	PeerUp             *prometheus.GaugeVec   // protocol, peer
	PeerRTT            *prometheus.GaugeVec   // protocol, peer (seconds)
	PeerRestartCounter *prometheus.GaugeVec   // protocol, peer (remote restart counter)
	PeerRestarts       *prometheus.CounterVec // protocol, peer
	RoutingLookups     *prometheus.CounterVec // protocol, result=hit|miss
	SecurityDrops      *prometheus.CounterVec // protocol, reason
	RateLimitDrops     *prometheus.CounterVec // protocol
	TableUtilization   *prometheus.GaugeVec   // protocol, table (0..1)
	collectors         []prometheus.Collector
}

// New creates the collectors and registers them on reg. Pass an isolated
// prometheus.NewRegistry() in tests. An empty namespace uses DefaultNamespace.
func New(reg prometheus.Registerer, namespace string) (*Metrics, error) {
	if namespace == "" {
		namespace = DefaultNamespace
	}
	c := func(name, help string, labels ...string) *prometheus.CounterVec {
		return prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Name: name, Help: help}, labels)
	}
	g := func(name, help string, labels ...string) *prometheus.GaugeVec {
		return prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: namespace, Name: name, Help: help}, labels)
	}
	m := &Metrics{
		ConfigReloads:      c("config_reloads_total", "Config reload attempts by result.", "source", "result"),
		ConfigReloadErrors: c("config_reload_errors_total", "Failed config reloads.", "source"),
		ConfigLastReload:   g("config_last_reload_timestamp_seconds", "Unix time of last successful config reload.", "source"),
		PeerUp:             g("peer_up", "1 if the peer is up, 0 if down.", "protocol", "peer"),
		PeerRTT:            g("peer_rtt_seconds", "Last Echo/DWR/BEAT round-trip time in seconds.", "protocol", "peer"),
		PeerRestartCounter: g("peer_restart_counter", "Last restart counter reported by the peer.", "protocol", "peer"),
		PeerRestarts:       c("peer_restarts_total", "Detected peer restarts.", "protocol", "peer"),
		RoutingLookups:     c("routing_lookups_total", "Routing lookups by result (hit|miss).", "protocol", "result"),
		SecurityDrops:      c("security_drops_total", "Messages dropped by allowlist/security policy.", "protocol", "reason"),
		RateLimitDrops:     c("ratelimit_drops_total", "Messages dropped by rate limiting.", "protocol"),
		TableUtilization:   g("table_utilization_ratio", "Session/transaction table fill ratio (0..1).", "protocol", "table"),
	}
	m.collectors = []prometheus.Collector{
		m.ConfigReloads, m.ConfigReloadErrors, m.ConfigLastReload, m.PeerUp, m.PeerRTT,
		m.PeerRestartCounter, m.PeerRestarts, m.RoutingLookups, m.SecurityDrops,
		m.RateLimitDrops, m.TableUtilization,
	}
	for _, col := range m.collectors {
		if err := reg.Register(col); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// Collectors returns all registered collectors.
func (m *Metrics) Collectors() []prometheus.Collector { return m.collectors }

// ObserveReload records a config reload outcome for source.
func (m *Metrics) ObserveReload(source string, ts float64, err error) {
	if err != nil {
		m.ConfigReloads.WithLabelValues(source, "error").Inc()
		m.ConfigReloadErrors.WithLabelValues(source).Inc()
		return
	}
	m.ConfigReloads.WithLabelValues(source, "success").Inc()
	m.ConfigLastReload.WithLabelValues(source).Set(ts)
}

// ObserveLookup records a routing lookup hit or miss.
func (m *Metrics) ObserveLookup(protocol string, hit bool) {
	r := "miss"
	if hit {
		r = "hit"
	}
	m.RoutingLookups.WithLabelValues(protocol, r).Inc()
}

// SetPeerRestartCounter records the peer's restart counter, incrementing the
// restart total when it changes from a previously observed non-zero value.
// Callers needing exact semantics may use PeerRestarts directly.
func (m *Metrics) SetPeerRestartCounter(protocol, peer string, v float64, changed bool) {
	m.PeerRestartCounter.WithLabelValues(protocol, peer).Set(v)
	if changed {
		m.PeerRestarts.WithLabelValues(protocol, peer).Inc()
	}
}
