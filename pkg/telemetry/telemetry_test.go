package telemetry

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestRegisterIsolated(t *testing.T) {
	for i := 0; i < 2; i++ { // two isolated registries must not collide
		if _, err := New(prometheus.NewRegistry(), ""); err != nil {
			t.Fatal(err)
		}
	}
	reg := prometheus.NewRegistry()
	if _, err := New(reg, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := New(reg, "x"); err == nil {
		t.Fatal("expected duplicate registration error")
	}
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
	return rr
}

func TestHandlers(t *testing.T) {
	reg := prometheus.NewRegistry()
	m, err := New(reg, "")
	if err != nil {
		t.Fatal(err)
	}
	m.ObserveLookup("gtp", true)
	m.ObserveReload("yaml", 1, errors.New("boom"))
	ready := true
	mux := NewMux(reg, Check{Name: "config", Fn: func(context.Context) error {
		if ready {
			return nil
		}
		return errors.New("secret detail")
	}})

	if rr := get(mux, "/metrics"); rr.Code != 200 ||
		!strings.Contains(rr.Body.String(), `roaming_routing_lookups_total{protocol="gtp",result="hit"} 1`) ||
		!strings.Contains(rr.Body.String(), "roaming_config_reload_errors_total") {
		t.Fatalf("metrics: %d %s", rr.Code, rr.Body)
	}
	if rr := get(mux, "/healthz"); rr.Code != 200 {
		t.Fatal("healthz")
	}
	if rr := get(mux, "/readyz"); rr.Code != 200 {
		t.Fatal("readyz should be ready")
	}
	ready = false
	rr := get(mux, "/readyz")
	if rr.Code != 503 || !strings.Contains(rr.Body.String(), "config") || strings.Contains(rr.Body.String(), "secret detail") {
		t.Fatalf("readyz: %d %s", rr.Code, rr.Body)
	}
}
