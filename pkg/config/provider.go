package config

import (
	"context"
	"sync"
	"time"
)

// Provider is the unified contract implemented by every configuration backend
// (YAML file, SQL database, HTTP pull, ...). A provider feeds a Store: it
// performs an initial load, keeps the store fresh in the background and
// reports its own health. Invalid or unreachable sources never replace the
// last-known-good snapshot (fail closed).
type Provider[T Validator] interface {
	// Start performs the initial load, returning its error, then watches
	// the source in the background until ctx is cancelled or Close is called.
	Start(ctx context.Context) error
	// Health reports the current backend health. It must be cheap and safe
	// for concurrent use.
	Health() Health
	// Close stops background work and releases resources. It is idempotent.
	Close() error
}

// Health is a point-in-time view of a provider's status.
type Health struct {
	Healthy             bool      // last load attempt succeeded
	LastSuccess         time.Time // zero if never
	LastError           string    // sanitised message of the last failure
	LastErrorAt         time.Time
	ConsecutiveFailures uint64
}

// HealthTracker is a small race-free helper providers embed to implement
// Provider.Health.
type HealthTracker struct {
	mu sync.Mutex
	h  Health
}

// Success records a successful load or revalidation.
func (t *HealthTracker) Success() {
	t.mu.Lock()
	t.h.Healthy = true
	t.h.LastSuccess = time.Now()
	t.h.ConsecutiveFailures = 0
	t.mu.Unlock()
}

// Failure records a failed load. err must already be free of credentials.
func (t *HealthTracker) Failure(err error) {
	t.mu.Lock()
	t.h.Healthy = false
	t.h.ConsecutiveFailures++
	t.h.LastErrorAt = time.Now()
	if err != nil {
		t.h.LastError = err.Error()
	}
	t.mu.Unlock()
}

// Health returns a copy of the current state.
func (t *HealthTracker) Health() Health {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.h
}
