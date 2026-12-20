#!/usr/bin/env bash
# Smoke test for docker-compose.demo.yaml: brings the stack up, checks that
# Prometheus scrapes the demo and that Grafana is healthy with the datasource
# and dashboards provisioned, then tears everything down.
set -euo pipefail
cd "$(dirname "$0")/.."
compose=(docker compose -f docker-compose.demo.yaml)
cleanup() {
  "${compose[@]}" logs --no-color --tail=50 || true
  "${compose[@]}" down -v
}
trap cleanup EXIT

"${compose[@]}" up -d --build --wait --wait-timeout 180

retry() { # retry <description> <command...>
  local what=$1
  shift
  for _ in $(seq 1 40); do
    if "$@" >/dev/null 2>&1; then
      echo "ok: $what"
      return 0
    fi
    sleep 2
  done
  echo "FAIL: $what" >&2
  return 1
}

prom_has() {
  curl -fsS http://127.0.0.1:9090/api/v1/query --data-urlencode "query=$1" | grep -q '"result":\[{'
}
grafana_has() { # grafana_has <path> <substring>
  curl -fsS "http://127.0.0.1:3000$1" | grep -q "$2"
}

retry "demo /metrics" curl -fsS http://127.0.0.1:8080/metrics
retry "prometheus target is up" prom_has 'up{job="roaming-core-demo"} == 1'
retry "peer_up scraped" prom_has 'roaming_peer_up{peer="peer-a"} == 1'
retry "config reload scraped" prom_has 'roaming_config_reloads_total{result="success"}'
retry "grafana healthy" curl -fsS http://127.0.0.1:3000/api/health
retry "grafana datasource" grafana_has /api/datasources '"type":"prometheus"'
retry "grafana dashboards" grafana_has "/api/search?type=dash-db" roaming
echo "demo smoke test passed"
