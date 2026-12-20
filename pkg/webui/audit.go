package webui

import (
	"log/slog"
	"sync"
	"time"
)

// DefaultAuditCapacity bounds the in-memory audit ring.
const DefaultAuditCapacity = 1000

// Audit outcomes.
const (
	OutcomeOK     = "ok"
	OutcomeDenied = "denied"
	OutcomeFailed = "failed"
)

// Entry is one audit record. Summary never contains secrets or raw IMSIs.
type Entry struct {
	ID      uint64    `json:"id"`
	Time    time.Time `json:"time"`
	Actor   string    `json:"actor"`
	Role    string    `json:"role"`
	Action  string    `json:"action"`
	Outcome string    `json:"outcome"`
	Summary string    `json:"summary"`
	Remote  string    `json:"remote"`
	Version uint64    `json:"version,omitempty"` // active config version after the action
}

// Audit is a bounded, concurrency-safe change log. Every entry is also
// emitted through slog and forwarded to an optional sink for persistence.
type Audit struct {
	mu   sync.Mutex
	buf  []Entry
	head int
	n    int
	next uint64
	log  *slog.Logger
	sink func(Entry)
	now  func() time.Time
}

func newAudit(capacity int, log *slog.Logger, sink func(Entry), now func() time.Time) *Audit {
	if capacity <= 0 {
		capacity = DefaultAuditCapacity
	}
	return &Audit{buf: make([]Entry, capacity), log: log, sink: sink, now: now}
}

// Record stamps, redacts and stores e.
func (a *Audit) Record(e Entry) Entry {
	e.Summary = Redact(e.Summary)
	e.Time = a.now().UTC()
	a.mu.Lock()
	a.next++
	e.ID = a.next
	a.buf[(a.head+a.n)%len(a.buf)] = e
	if a.n < len(a.buf) {
		a.n++
	} else {
		a.head = (a.head + 1) % len(a.buf)
	}
	a.mu.Unlock()
	if a.log != nil {
		a.log.Info("audit", "actor", e.Actor, "role", e.Role, "action", e.Action, "outcome", e.Outcome, "summary", e.Summary, "remote", e.Remote)
	}
	if a.sink != nil {
		a.sink(e)
	}
	return e
}

// List returns up to limit entries, newest first (limit <= 0 means all).
func (a *Audit) List(limit int) []Entry {
	a.mu.Lock()
	defer a.mu.Unlock()
	if limit <= 0 || limit > a.n {
		limit = a.n
	}
	out := make([]Entry, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, a.buf[(a.head+a.n-1-i)%len(a.buf)])
	}
	return out
}
