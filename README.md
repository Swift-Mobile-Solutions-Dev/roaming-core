# roaming-core

Open-source (Apache 2.0) shared Go control-plane library module for the **Open-Source Roaming Suite**, imported by [`gtp-proxy`](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy), [`diameter-dra`](https://github.com/Swift-Mobile-Solutions-Dev/diameter-dra), and [`ss7-stp`](https://github.com/Swift-Mobile-Solutions-Dev/ss7-stp).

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

## Roadmap & Architecture

See the suite roadmap in [`gtp-proxy/docs/PLAN.md`](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/blob/main/docs/PLAN.md) and this repository's [Issues](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core/issues).

## Integration, Conformance Tests & Demo

- [`docs/INTEGRATION.md`](docs/INTEGRATION.md) — step-by-step wiring of `config`, `routing`, `allowlist`, `webui`, `logging` and `telemetry` into a daemon.
- [`pkg/testkit`](pkg/testkit) — reusable contract tests for config reload atomicity, PII log masking and Prometheus metric exposure.
- `go run ./cmd/roaming-core-demo` — standalone demo (Web GUI, YAML/SQLite store, simulator, `/metrics`); `docker compose -f docker-compose.demo.yaml up --build` adds Prometheus + Grafana, and `bash scripts/demo-smoke.sh` runs the container smoke test.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
