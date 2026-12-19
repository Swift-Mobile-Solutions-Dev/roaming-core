# CLAUDE.md — Repository Engineering Rules

## Overview
`roaming-core` is an open-source (Apache 2.0) shared Go control-plane module imported by `gtp-proxy`, `diameter-dra`, and `ss7-stp`. It provides pluggable configuration backends (YAML, SQL DB, HTTP pull), an embeddable Web Config GUI, RBAC/audit logging, a dry-run route simulator, Prometheus/Grafana monitoring assets, and shared peer/allowlist primitives.

## Language & Build Standards
- **Go version:** Go 1.23+.
- **Module path:** `github.com/Swift-Mobile-Solutions-Dev/roaming-core`
- **Required checks before opening or updating any PR:**
  - `go vet ./...`
  - `go test -race -count=1 ./...`
- Keep packages clean, idiomatic, and modular (`pkg/`, `internal/`, `cmd/`, `monitoring/`).
- Keep individual source files concise and focused (target **under ~500 lines** per file; split cohesive helpers when a file grows beyond that).
- Prefer standard library (`log/slog`, `net/netip`, `net/http`, `database/sql`, `embed`, `sync`, `context`) and minimal, well-maintained dependencies.

## Concurrency & Security Hygiene
- All shared state (config snapshots, route tables, peer health registries, audit buffers) must be race-free under `go test -race`.
- Use `atomic.Pointer` for lock-free config snapshots on the hot path.
- Never log raw IMSIs, MSISDNs, database DSNs, or credentials — always use the PII-masking logger helpers.
- Fail closed on invalid configuration snapshots (retain last-known-good snapshot and increment error telemetry).

## Open-Source Hygiene
- This repository is **100% public under Apache 2.0**.
- Never commit private IPs, customer/operator names, credentials, internal URLs, or proprietary schemas. Use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and test IMSIs (`00101...`, `99999...`) in examples and tests.

## Workflow & Merge Rules
- **NEVER edit `.github/workflows/*`** unless an issue explicitly instructs you to do so.
- Open all pull requests against `main`.
- If a PR is closed, stop immediately — do not reopen or create a duplicate PR.
