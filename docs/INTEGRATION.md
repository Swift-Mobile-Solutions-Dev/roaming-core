# Integrating roaming-core into a daemon

This guide shows how `gtp-proxy`, `diameter-dra` and `ss7-stp` wire the
`roaming-core` packages into their process. All three follow the same recipe;
only the protocol-specific key lookups differ (GTP uses IMSI/APN, Diameter
uses IMSI/realm, SS7 uses global title/point code).

A complete, tested reference implementation lives in
[`internal/demo`](../internal/demo) (run it with `cmd/roaming-core-demo`, see
[Demo](#demo-harness)). Examples below use RFC 5737 documentation IPs and test
IMSIs only.

```
go get github.com/Swift-Mobile-Solutions-Dev/roaming-core@latest
```

## Architecture at a glance

```
 YAML file / SQL DB / HTTP pull ──▶ config.Provider ──▶ config.Store (atomic.Pointer snapshot)
                                                              │ Load() on the hot path, lock-free
        webui.Server ──(validate + persist + swap)────────────┤
                                                              ▼
                              routing tries · allowlist · peer.Registry ──▶ telemetry.Metrics
                                    logging (PII-masked slog) used everywhere
```

1. A **provider** loads and validates the source and publishes immutable
   snapshots into a `config.Store`. Invalid input never replaces the
   last-known-good snapshot (fail closed) and bumps `Store.Errors()`.
2. The daemon **derives its hot-path structures** (routing tries, allowlist)
   from each snapshot and swaps them atomically.
3. The **Web UI** edits the same store through an `Applier`; the **peer
   registry** and **telemetry** expose live health.

## Step 1 — Logging (`pkg/logging`)

Create the logger first so every other component can use it. It masks IMSIs,
MSISDNs, DSNs and credentials in messages, attribute values, groups and errors.

```go
lg := logging.New(os.Stderr, logging.Options{Level: slog.LevelInfo})
log := lg.Logger            // *slog.Logger; pass it to providers and webui
// lg.SetLevelString("debug") may be wired to SIGUSR1 or an admin endpoint.
```

Never log with `fmt`/`log` directly, and never pass config contents or DSNs to
a non-masking logger.

## Step 2 — Configuration (`pkg/config`)

Pick one backend per deployment. All are `config.Provider`s feeding a
`*config.Store[*config.Config]`.

```go
store := config.NewStore[*config.Config]()

// YAML (default): atomic reload on SIGHUP, fsnotify and ConfigMap symlink swaps.
prov := yamlprovider.NewConfig("/etc/gtp-proxy/roaming.yaml", store, yamlprovider.WithLogger(log))

// SQL (PostgreSQL, MySQL, SQLite): versioned immutable revisions, polling and notify.
//   import _ ".../pkg/config/sqlprovider/drivers"
//   prov, err := sqlprovider.Open("pgx", os.Getenv("ROAMING_DB_DSN"), store,
//       sqlprovider.WithAutoMigrate(true), sqlprovider.WithLogger(log))

// HTTP pull: ETag/versioned JSON polling, see pkg/config/httpprovider.

if err := prov.Start(ctx); err != nil { // initial load; fail startup on error
    return err
}
defer prov.Close()
```

`Start` returns the initial load error, so a daemon never starts with no valid
configuration. `prov.Health()` feeds readiness and the Web UI.

The shared schema (`config.Config`) carries `Peers`, `Routes.{IMSI,GT,APN}`,
`Allowlist` and `Modes`. Daemons that need extra fields wrap or extend it in
their own file; keep the shared sections intact so the GUI keeps working.

## Step 3 — Routing and allowlist (`pkg/routing`, `pkg/allowlist`)

Build the lookup structures **once per snapshot**, never per packet, and keep
them behind an `atomic.Pointer` so the hot path is lock-free.

```go
type tables struct {
    version uint64
    imsi    *routing.DigitTrie
    apn     *routing.APNMatcher
    allow   *allowlist.List
    peers   map[string]config.Peer
}

var active atomic.Pointer[tables]

func build(s *config.Snapshot[*config.Config]) (*tables, error) {
    t := &tables{version: s.Version, imsi: routing.NewDigitTrie(), apn: routing.NewAPNMatcher(),
        peers: map[string]config.Peer{}}
    for _, p := range s.Value.Peers {
        t.peers[p.Name] = p
    }
    for _, r := range s.Value.Routes.IMSI {
        if err := t.imsi.Insert(routing.Route{Match: r.Match, Target: r.Peer, Priority: r.Priority, Name: r.Name}); err != nil {
            return nil, err
        }
    }
    // ... APN and GT the same way ...
    al, err := allowlist.New(allowlist.Spec{
        CIDRs: s.Value.Allowlist.CIDRs, PointCodes: s.Value.Allowlist.PointCodes,
        Realms: s.Value.Allowlist.Realms, IMSIPrefixes: s.Value.Allowlist.IMSIPrefixes,
    })
    if err != nil {
        return nil, err
    }
    t.allow = al
    return t, nil
}
```

Re-run `build` whenever `store.Load().Version` changes and `active.Store(t)` on
success. If `build` fails keep the old tables and count the failure with
`metrics.ObserveReload(source, 0, err)`.

On the hot path:

```go
t := active.Load()
if !t.allow.AllowAddr(srcAddr) { metrics.SecurityDrops.WithLabelValues("gtp", "src_not_allowed").Inc(); return }
route, ok := t.imsi.Lookup(imsi)
metrics.ObserveLookup("gtp", ok)
```

Allowlists are fail closed: an empty list denies everything.

## Step 4 — Peer health (`pkg/peer`)

Share one `peer.Registry` between the protocol state machines and the GUI.

```go
reg := peer.NewRegistry()
reg.Register("peer-a")                         // initially Down (fail closed)
reg.SetState("peer-a", peer.Up)                // on Echo/DWA/BEAT success
reg.ObserveRTT("peer-a", rtt)
reg.RecordRestart("peer-a")                    // on GTP restart counter change etc.
```

Register new peers and `Remove` deleted ones when a snapshot changes.

## Step 5 — Telemetry (`pkg/telemetry`)

```go
reg := prometheus.NewRegistry()
metrics, err := telemetry.New(reg, "")         // "" -> namespace "roaming"
adminMux.Handle("/", telemetry.NewMux(reg, telemetry.Check{
    Name: "config", Fn: func(context.Context) error {
        if store.Load() == nil || !prov.Health().Healthy { return errors.New("config") }
        return nil
    },
}))                                             // serves /metrics /healthz /readyz
```

Use the suite metrics (`ObserveReload`, `PeerUp`, `PeerRTT`, `RoutingLookups`,
`SecurityDrops`, ...) rather than inventing names: the dashboards and alert
rules in `monitoring/` are built on them. Label values must come from bounded
sets (protocol, configured peer name, reason) — never IMSIs or MSISDNs.

Serve `/metrics` on a management listener that is not reachable from the
roaming network.

## Step 6 — Web Config GUI (`pkg/webui`, `pkg/auth`)

```go
authn, err := auth.NewStatic([]auth.Token{{Value: os.Getenv("ADMIN_TOKEN"), Subject: "ops", Role: auth.Admin}}, nil)
// or OIDC (auth.NewOIDC...), or auth.Disabled{} for loopback-only development.

ui, err := webui.New(webui.Options{
    Store:    store,
    Auth:     authn,
    Peers:    reg,
    Provider: prov,                                      // backend health in the UI
    Applier:  webui.YAMLFileApplier("/etc/gtp-proxy/roaming.yaml"),
    Logger:   log,
})
adminMux.Handle("/config/", http.StripPrefix("/config", ui.Handler()))
```

Choose the `Applier` that matches the backend:

| Backend | Applier |
|---------|---------|
| YAML | `webui.YAMLFileApplier(path)` (temp file + fsync + rename) |
| SQL | `webui.ApplierFunc` calling `sqlprovider.Provider.Publish` |
| HTTP pull | none — the UI is read-only |

The apply flow is: validate → diff → persist through the `Applier` → atomically
swap the snapshot. A persist failure leaves the active config untouched. Every
action lands in the audit log (`ui.Audit()`, `GET /api/v1/audit`, optional
`AuditSink` for durable storage), with summaries redacted. Roles: `Viewer`
reads and simulates, `Operator` stages and applies, `Admin` also reads audit.

The simulator (`POST /api/v1/simulate`) evaluates IMSI/APN/GT keys against the
active or staged config without side effects.

## Step 7 — Reload loop

Wire provider changes into your derived tables and metrics. Providers do not
push callbacks, so poll the cheap atomic snapshot version:

```go
var seen uint64
for range time.Tick(250 * time.Millisecond) {
    s := store.Load()
    if s == nil || s.Version == seen { continue }
    t, err := build(s)
    if err != nil {
        metrics.ObserveReload("yaml", 0, err)
        continue
    }
    active.Store(t)
    seen = s.Version
    metrics.ObserveReload("yaml", float64(time.Now().Unix()), nil)
}
```

(`internal/demo/sync.go` shows the same pattern, including peer bookkeeping.)

## Step 8 — Prove it with `pkg/testkit`

Import the conformance helpers in each daemon's tests. They take the minimal
`testkit.T` interface, which `*testing.T` satisfies.

```go
func TestRoamingCoreContract(t *testing.T) {
    d := startDaemonForTest(t)                          // your wiring

    // 1. Reload atomicity and fail-closed behaviour through the real reload path.
    reload := func(ctx context.Context, cfg *config.Config) error { return d.WriteConfigAndReload(cfg) }
    testkit.AssertReloadAtomic(t, d.Store, reload, []*config.Config{variantA, variantB})
    testkit.AssertInvalidReloadRejected(t, d.Store, reload, invalidCfg)

    // 2. No raw IMSI / MSISDN / credential reaches the logs.
    testkit.AssertLogsMasked(t, func(w io.Writer) *slog.Logger { return d.NewLogger(w) })

    // 3. Suite metrics are exposed and free of subscriber identifiers.
    exp := testkit.Scrape(t, d.AdminHandler(), "/metrics")
    testkit.AssertMetricsExposed(t, exp, testkit.SuiteMetrics...)
    testkit.AssertMetricsPIIFree(t, exp)
}
```

| Helper | Guarantees |
|--------|------------|
| `AssertReloadAtomic` | Concurrent readers only ever see complete snapshots (initial or a variant), versions never regress, every reload becomes visible |
| `AssertInvalidReloadRejected` | An invalid config keeps the last-known-good snapshot and is reported (error or `Store.Errors()`) |
| `AssertLogsMasked` | IMSI, MSISDN, DSN passwords, bearer tokens never appear in log output, across message text, attrs, groups, `With` and errors |
| `AssertMetricsExposed` / `SuiteMetrics` | Required metric families are present, typed and populated |
| `AssertMetricsPIIFree` | No identifier-named labels and no IMSI/MSISDN-like label values |

Vector metrics only appear after a label set was observed, so drive the daemon
(load a config, register a peer) before scraping.

## Demo harness

`cmd/roaming-core-demo` runs the whole stack in one process:

```
go run ./cmd/roaming-core-demo -backend yaml   -data-dir ./demo-data    # or -backend sqlite
DEMO_ADMIN_TOKEN=change-me-0123456789 go run ./cmd/roaming-core-demo    # require a bearer token
```

It serves the GUI and API on `/`, plus `/metrics`, `/healthz` and `/readyz`
(default `127.0.0.1:8080`). Without `DEMO_ADMIN_TOKEN` the GUI is
unauthenticated and only loopback clients are accepted.

`docker-compose.demo.yaml` adds Prometheus and Grafana (dashboards from
`monitoring/grafana/dashboards` and alert rules from
`monitoring/alertmanager/alerts.yaml`). To run the container smoke test (also
suitable for CI on a runner with Docker):

```
bash scripts/demo-smoke.sh
```

The Go end-to-end test (`go test ./internal/demo`) boots the server, applies a
config over the API, verifies the hot reload, runs a dry-run lookup, checks the
audit log and scrapes `/metrics`, for both the YAML and SQLite backends.

## Checklist

- [ ] Logger created via `pkg/logging`; no direct `fmt`/`log` output of identifiers.
- [ ] Provider `Start` error aborts startup; `Close` on shutdown.
- [ ] Hot-path tables derived once per snapshot and swapped via `atomic.Pointer`.
- [ ] Invalid reloads keep the old tables and call `ObserveReload` with the error.
- [ ] Allowlist applied before routing; empty list means deny.
- [ ] `/metrics` on a management listener; labels are bounded.
- [ ] Web UI authenticated (never `auth.Disabled{AllowRemote: true}` in production).
- [ ] `pkg/testkit` contract test present and passing under `go test -race`.
