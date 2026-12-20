package webui

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
)

const maxBody = 1 << 20

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": Redact(msg)})
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("invalid JSON body: trailing data")
	}
	return nil
}

func clone(c *config.Config) *config.Config {
	b, _ := json.Marshal(c)
	var out config.Config
	_ = json.Unmarshal(b, &out)
	return &out
}

func (s *Server) record(r *http.Request, action, outcome, summary string) Entry {
	p, _ := auth.FromContext(r.Context())
	e := Entry{Action: action, Outcome: outcome, Summary: summary, Remote: remoteHost(r)}
	if p != nil {
		e.Actor, e.Role = p.Subject, p.Role.String()
	}
	if snap := s.opts.Store.Load(); snap != nil {
		e.Version = snap.Version
	}
	return s.audit.Record(e)
}

func (s *Server) active(w http.ResponseWriter) *config.Snapshot[*config.Config] {
	snap := s.opts.Store.Load()
	if snap == nil {
		writeError(w, http.StatusServiceUnavailable, "no active configuration loaded")
	}
	return snap
}

func (s *Server) handleWhoami(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"subject": p.Subject, "role": p.Role.String(), "method": p.Method, "writable": s.Writable()})
}

type providerHealth struct {
	Healthy             bool      `json:"healthy"`
	LastSuccess         time.Time `json:"last_success"`
	LastError           string    `json:"last_error,omitempty"`
	ConsecutiveFailures uint64    `json:"consecutive_failures"`
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	out := map[string]any{"writable": s.Writable(), "rejected_updates": s.opts.Store.Errors()}
	if err := s.opts.Store.LastError(); err != nil {
		out["last_rejection"] = Redact(err.Error())
	}
	if snap := s.opts.Store.Load(); snap != nil {
		out["version"], out["hash"], out["loaded_at"] = snap.Version, snap.Hash, snap.LoadedAt
	}
	if s.opts.Provider != nil {
		h := s.opts.Provider.Health()
		out["provider"] = providerHealth{h.Healthy, h.LastSuccess, Redact(h.LastError), h.ConsecutiveFailures}
	}
	s.mu.Lock()
	out["has_staged"] = s.staged != nil
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

type peerView struct {
	Name     string     `json:"name"`
	Address  string     `json:"address,omitempty"`
	Realm    string     `json:"realm,omitempty"`
	State    string     `json:"status"`
	RTTMs    float64    `json:"rtt_ms"`
	Restarts uint64     `json:"restarts"`
	LastSeen *time.Time `json:"last_seen,omitempty"`
	InConfig bool       `json:"in_config"`
}

func (s *Server) handlePeers(w http.ResponseWriter, _ *http.Request) {
	views := map[string]*peerView{}
	var order []string
	if snap := s.opts.Store.Load(); snap != nil {
		for _, p := range snap.Value.Peers {
			views[p.Name] = &peerView{Name: p.Name, Address: p.Address, Realm: p.Realm, State: peer.Down.String(), InConfig: true}
			order = append(order, p.Name)
		}
	}
	if s.opts.Peers != nil {
		for _, i := range s.opts.Peers.List() {
			v, ok := views[i.Name]
			if !ok {
				v = &peerView{Name: i.Name}
				views[i.Name] = v
				order = append(order, i.Name)
			}
			v.State, v.RTTMs, v.Restarts = i.State.String(), float64(i.RTT)/float64(time.Millisecond), i.Restarts
			if !i.LastSeen.IsZero() {
				t := i.LastSeen
				v.LastSeen = &t
			}
		}
	}
	out := make([]*peerView, 0, len(order))
	for _, n := range order {
		out = append(out, views[n])
	}
	writeJSON(w, http.StatusOK, map[string]any{"peers": out})
}

func (s *Server) handleConfig(w http.ResponseWriter, _ *http.Request) {
	snap := s.active(w)
	if snap == nil {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": snap.Version, "hash": snap.Hash, "loaded_at": snap.LoadedAt, "writable": s.Writable(), "config": snap.Value})
}

func (s *Server) handleGetStaged(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	st := s.staged
	s.mu.Unlock()
	if st == nil {
		writeError(w, http.StatusNotFound, "no staged configuration")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"base_version": st.baseVersion, "staged_by": st.by, "staged_at": st.at, "config": st.cfg})
}

func (s *Server) handlePutStaged(w http.ResponseWriter, r *http.Request) {
	if !s.Writable() {
		s.record(r, "stage", OutcomeDenied, "backend is read-only")
		writeError(w, http.StatusForbidden, "configuration backend is read-only")
		return
	}
	var cfg config.Config
	if err := decodeBody(w, r, &cfg); err != nil {
		s.record(r, "stage", OutcomeFailed, "malformed request body")
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := cfg.Validate(); err != nil {
		s.record(r, "stage", OutcomeFailed, "validation rejected: "+err.Error())
		writeError(w, http.StatusBadRequest, "validation failed: "+err.Error())
		return
	}
	snap := s.active(w)
	if snap == nil {
		return
	}
	p, _ := auth.FromContext(r.Context())
	d, err := computeDiff(snap.Value, &cfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "diff failed")
		return
	}
	s.mu.Lock()
	s.staged = &staged{cfg: &cfg, baseVersion: snap.Version, by: p.Subject, at: s.opts.Now().UTC()}
	s.mu.Unlock()
	s.record(r, "stage", OutcomeOK, d.Summary())
	writeJSON(w, http.StatusOK, map[string]any{"base_version": snap.Version, "diff": d})
}

func (s *Server) handleDiscard(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	had := s.staged != nil
	s.staged = nil
	s.mu.Unlock()
	if had {
		s.record(r, "discard", OutcomeOK, "staged configuration discarded")
	}
	writeJSON(w, http.StatusOK, map[string]bool{"discarded": had})
}

func (s *Server) handleDiff(w http.ResponseWriter, _ *http.Request) {
	snap := s.active(w)
	if snap == nil {
		return
	}
	s.mu.Lock()
	st := s.staged
	s.mu.Unlock()
	if st == nil {
		writeError(w, http.StatusNotFound, "no staged configuration")
		return
	}
	d, err := computeDiff(snap.Value, st.cfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "diff failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"base_version": st.baseVersion, "active_version": snap.Version, "stale": st.baseVersion != snap.Version, "diff": d})
}

// handleApply validates the staged config again, persists it through the
// Applier and only then swaps the in-memory snapshot, all under one lock, so
// readers observe either the old or the new configuration, never a mix.
func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Writable() {
		s.record(r, "apply", OutcomeDenied, "backend is read-only")
		writeError(w, http.StatusForbidden, "configuration backend is read-only")
		return
	}
	snap := s.active(w)
	if snap == nil {
		return
	}
	st := s.staged
	if st == nil {
		writeError(w, http.StatusConflict, "no staged configuration")
		return
	}
	if st.baseVersion != snap.Version {
		s.record(r, "apply", OutcomeFailed, fmt.Sprintf("stale staging: staged against v%d, active is v%d", st.baseVersion, snap.Version))
		writeError(w, http.StatusConflict, "active configuration changed since staging; re-stage your changes")
		return
	}
	if err := st.cfg.Validate(); err != nil {
		s.record(r, "apply", OutcomeFailed, "validation rejected: "+err.Error())
		writeError(w, http.StatusBadRequest, "validation failed: "+err.Error())
		return
	}
	d, err := computeDiff(snap.Value, st.cfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "diff failed")
		return
	}
	raw, err := marshalYAML(st.cfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "serialise failed")
		return
	}
	if err := s.opts.Applier.Apply(r.Context(), st.cfg, raw); err != nil {
		s.record(r, "apply", OutcomeFailed, "persist failed: "+err.Error())
		writeError(w, http.StatusBadGateway, "persisting configuration failed")
		return
	}
	nsnap, err := s.opts.Store.Update(st.cfg, raw)
	if err != nil {
		s.record(r, "apply", OutcomeFailed, "activation rejected: "+err.Error())
		writeError(w, http.StatusInternalServerError, "activation failed: "+err.Error())
		return
	}
	s.staged = nil
	s.record(r, "apply", OutcomeOK, d.Summary())
	writeJSON(w, http.StatusOK, map[string]any{"version": nsnap.Version, "hash": nsnap.Hash, "diff": d})
}

func (s *Server) handleSimulate(w http.ResponseWriter, r *http.Request) {
	var req SimRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.IMSI == "" && req.APN == "" && req.GT == "" {
		writeError(w, http.StatusBadRequest, "provide at least one of imsi, apn, gt")
		return
	}
	var cfg *config.Config
	var version uint64
	switch req.Target {
	case "", "active":
		req.Target = "active"
		snap := s.active(w)
		if snap == nil {
			return
		}
		cfg, version = snap.Value, snap.Version
	case "staged":
		s.mu.Lock()
		if s.staged != nil {
			cfg = s.staged.cfg
		}
		s.mu.Unlock()
		if cfg == nil {
			writeError(w, http.StatusNotFound, "no staged configuration")
			return
		}
	default:
		writeError(w, http.StatusBadRequest, `target must be "active" or "staged"`)
		return
	}
	resp := simulate(cfg, s.opts.Peers, req)
	resp.Target, resp.Version = req.Target, version
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = n
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": s.audit.List(limit)})
}
