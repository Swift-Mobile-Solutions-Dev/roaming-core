# roaming-core

Open-source (Apache 2.0) shared Go control-plane library module for the **Open-Source Roaming Suite**, imported by [`gtp-proxy`](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy), [`diameter-dra`](https://github.com/Swift-Mobile-Solutions-Dev/diameter-dra), [`ss7-stp`](https://github.com/Swift-Mobile-Solutions-Dev/ss7-stp), and [`smsc`](https://github.com/Swift-Mobile-Solutions-Dev/smsc).

## What `roaming-core` Provides

- **Pluggable Configuration Backends:**
  - **YAML file** (default, zero external dependencies, atomic `SIGHUP` + `fsnotify` reload).
  - **SQL Database Backend** (PostgreSQL, MySQL, SQLite) with versioned schema migrations, atomic config snapshots, and polling / change-notification reload.
  - **Generic HTTP Pull Provider** (ETag / versioned JSON polling with fail-safe last-known-good fallback).
- **Embeddable Web Config GUI:**
  - Lightweight admin UI (served embedded inside any daemon or standalone) with optional RBAC/OIDC auth.
  - Manage peers, IMSI/APN/Global Title routing tables, allowlists, mode toggles, change audit log, config diff preview, and atomic hot-reload.
  - Built-in **dry-run route lookup simulator** to test candidate rules before applying.
- **Shared Primitives & Monitoring Pack:**
  - Longest-prefix IMSI/GT/APN matchers and fail-closed CIDR/peer allowlists.
  - Structured, IMSI-masked `log/slog` JSON logging and live peer health primitives.
  - Ready-to-deploy Prometheus scrape configs, Alertmanager rules, and Grafana dashboards.

## Suite Repositories

- [`gtp-proxy`](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy) — S8 GTPv2-C & GTPv1-U Roaming Proxy
- [`roaming-core`](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core) *(this repository)* — Shared Control-Plane, Web GUI & Monitoring Module
- [`diameter-dra`](https://github.com/Swift-Mobile-Solutions-Dev/diameter-dra) — S6a/S6d Diameter Routing Agent
- [`ss7-stp`](https://github.com/Swift-Mobile-Solutions-Dev/ss7-stp) — SS7 SIGTRAN (`M3UA`/`SCCP`/`TCAP`/`MAP`) STP & MAP Router
- [`smsc`](https://github.com/Swift-Mobile-Solutions-Dev/smsc) — Multi-Protocol SMSC (`MAP`, `SMPP`, `SIP MESSAGE`, `HTTPS` with SMS LCR & Store-and-Forward)

## Roadmap & Architecture

See the suite roadmap in [`gtp-proxy/docs/PLAN.md`](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/blob/main/docs/PLAN.md) and this repository's [Issues](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core/issues).

## Integration, Conformance Tests & Demo

- [`docs/INTEGRATION.md`](docs/INTEGRATION.md) — step-by-step wiring of `config`, `routing`, `allowlist`, `webui`, `logging` and `telemetry` into a daemon.
- [`pkg/testkit`](pkg/testkit) — reusable contract tests for config reload atomicity, PII log masking and Prometheus metric exposure.
- `go run ./cmd/roaming-core-demo` — standalone demo (Web GUI, YAML/SQLite store, simulator, `/metrics`); `docker compose -f docker-compose.demo.yaml up --build` adds Prometheus + Grafana, and `bash scripts/demo-smoke.sh` runs the container smoke test.

## roaming-console (unified management console)

`cmd/roaming-console` manages `gtp-proxy`, `diameter-dra`, `ss7-stp` and `smsc` from one Web UI with **no database by default**.

```sh
ROAMING_CONSOLE_ADMIN_TOKEN=$(openssl rand -hex 24) \
ROAMING_CONSOLE_PULL_TOKENS=$(openssl rand -hex 24) \
go run ./cmd/roaming-console -config ./roaming-config.yaml \
  -daemon gtp-proxy=http://192.0.2.10:9100 -daemon ss7-stp=http://192.0.2.12:9100
```

- **Backends:** `-backend yaml` (default; atomic file writes via `webui.YAMLFileApplier`) or `-backend sql` with `-sql-driver pgx|mysql|sqlite` and the DSN in `ROAMING_CONSOLE_SQL_DSN`. Daemons may also mount the YAML file directly via `yamlprovider`.
- **Config pull:** `GET /api/v1/config/{gtp-proxy|diameter-dra|ss7-stp|smsc}` and `GET /config.yaml` with `Authorization: Bearer <pull token>`, strong `ETag` and `If-None-Match` → `304`. Point `pkg/config/httpprovider` at it. Pull tokens (`ROAMING_CONSOLE_PULL_TOKENS`, `service=token,...` or a bare token) are separate from operator credentials; with none configured the endpoints are not served.
- **UI:** `/` fleet overview (health, peers, Prometheus summary; unreachable daemons degrade gracefully) and the cross-protocol simulator (GTP IMSI/APN, Diameter IMSI/Destination-Realm, SS7 GT/point code/MAP operation); `/editor/` config editor with diff preview and atomic apply.
- **Security:** static tokens (`ROAMING_CONSOLE_{ADMIN,OPERATOR,VIEWER}_TOKEN`) and/or OIDC (`-oidc-*`); RBAC viewer/operator/admin; `-audit-log` persists config changes, logins and denials as JSON lines (`GET /api/v1/audit/history`, admin).
- **Packaging:** [`Dockerfile`](Dockerfile), [`deploy/helm/roaming-console`](deploy/helm/roaming-console), [`deploy/systemd/roaming-console.service`](deploy/systemd/roaming-console.service) and [`docker-compose.suite.yaml`](docker-compose.suite.yaml) (daemon images supplied via `GTP_PROXY_IMAGE`, `DIAMETER_DRA_IMAGE`, `SS7_STP_IMAGE`, `SMSC_IMAGE`).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
