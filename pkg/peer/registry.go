// Package peer provides a concurrency-safe registry of peer health state.
package peer

import (
	"sort"
	"sync"
	"time"
)

// State is a peer's health state.
type State int32

// Peer states. The zero value is Down (fail closed).
const (
	Down State = iota
	Up
	Degraded
)

func (s State) String() string {
	switch s {
	case Up:
		return "up"
	case Degraded:
		return "degraded"
	default:
		return "down"
	}
}

// Info is an immutable copy of a peer's status.
type Info struct {
	Name     string
	State    State
	RTT      time.Duration
	Restarts uint64
	LastSeen time.Time
}

// Registry tracks peers. All methods are safe for concurrent use.
type Registry struct {
	mu    sync.RWMutex
	peers map[string]*Info
	now   func() time.Time
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{peers: map[string]*Info{}, now: time.Now}
}

func (r *Registry) get(name string) *Info {
	p, ok := r.peers[name]
	if !ok {
		p = &Info{Name: name}
		r.peers[name] = p
	}
	return p
}

// Register ensures the peer exists (initially Down).
func (r *Registry) Register(name string) {
	r.mu.Lock()
	r.get(name)
	r.mu.Unlock()
}

// SetState sets the state and refreshes LastSeen when the peer is not Down.
func (r *Registry) SetState(name string, s State) {
	r.mu.Lock()
	p := r.get(name)
	p.State = s
	if s != Down {
		p.LastSeen = r.now()
	}
	r.mu.Unlock()
}

// ObserveRTT records a round-trip time and refreshes LastSeen.
func (r *Registry) ObserveRTT(name string, rtt time.Duration) {
	r.mu.Lock()
	p := r.get(name)
	p.RTT = rtt
	p.LastSeen = r.now()
	r.mu.Unlock()
}

// RecordRestart increments the restart counter (e.g. on a peer restart
// counter change or reconnect).
func (r *Registry) RecordRestart(name string) {
	r.mu.Lock()
	r.get(name).Restarts++
	r.mu.Unlock()
}

// Touch refreshes LastSeen.
func (r *Registry) Touch(name string) {
	r.mu.Lock()
	r.get(name).LastSeen = r.now()
	r.mu.Unlock()
}

// Get returns a copy of the peer's info.
func (r *Registry) Get(name string) (Info, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.peers[name]
	if !ok {
		return Info{}, false
	}
	return *p, true
}

// IsUp reports whether the peer is known and Up.
func (r *Registry) IsUp(name string) bool {
	i, ok := r.Get(name)
	return ok && i.State == Up
}

// Remove deletes a peer.
func (r *Registry) Remove(name string) {
	r.mu.Lock()
	delete(r.peers, name)
	r.mu.Unlock()
}

// List returns all peers sorted by name.
func (r *Registry) List() []Info {
	r.mu.RLock()
	out := make([]Info, 0, len(r.peers))
	for _, p := range r.peers {
		out = append(out, *p)
	}
	r.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
