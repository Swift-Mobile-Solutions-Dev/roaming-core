// Package config provides a generic, lock-free configuration snapshot store
// and the shared control-plane configuration schema.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Validator is implemented by configuration values that can check themselves.
type Validator interface {
	Validate() error
}

// Snapshot is an immutable, validated configuration with metadata.
type Snapshot[T Validator] struct {
	Value    T
	Version  uint64    // monotonically increasing, starts at 1
	Hash     string    // hex SHA-256 of the raw source bytes
	LoadedAt time.Time // time the snapshot was published
}

// Store holds the current snapshot behind an atomic.Pointer so readers on the
// hot path never block. Invalid updates are rejected and the last-known-good
// snapshot is retained (fail closed).
type Store[T Validator] struct {
	cur     atomic.Pointer[Snapshot[T]]
	mu      sync.Mutex // serialises writers only
	version uint64
	errs    atomic.Uint64
	lastErr atomic.Pointer[error]
}

// NewStore returns an empty store; Load returns nil until the first
// successful Update.
func NewStore[T Validator]() *Store[T] {
	return &Store[T]{}
}

// Load returns the current snapshot or nil if none has been published.
func (s *Store[T]) Load() *Snapshot[T] { return s.cur.Load() }

// Errors returns the number of rejected updates.
func (s *Store[T]) Errors() uint64 { return s.errs.Load() }

// LastError returns the most recent rejection reason, or nil.
func (s *Store[T]) LastError() error {
	if p := s.lastErr.Load(); p != nil {
		return *p
	}
	return nil
}

// Update validates v and, if valid, atomically publishes it. raw is the
// source material used to compute the snapshot hash. On validation failure the
// previous snapshot is kept, the error counter is incremented and the error is
// returned.
func (s *Store[T]) Update(v T, raw []byte) (*Snapshot[T], error) {
	if err := v.Validate(); err != nil {
		err = fmt.Errorf("config: invalid snapshot: %w", err)
		s.Reject(err)
		return nil, err
	}
	sum := sha256.Sum256(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.version++
	snap := &Snapshot[T]{Value: v, Version: s.version, Hash: hex.EncodeToString(sum[:]), LoadedAt: time.Now()}
	s.cur.Store(snap)
	return snap, nil
}

// Reject records a failed load (e.g. unreadable or unparsable source) without
// touching the current snapshot.
func (s *Store[T]) Reject(err error) {
	s.errs.Add(1)
	s.lastErr.Store(&err)
}
