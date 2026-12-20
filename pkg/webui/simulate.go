package webui

import (
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/allowlist"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/routing"
)

// SimRequest is a dry-run lookup. At least one key is required.
type SimRequest struct {
	IMSI   string `json:"imsi"`
	APN    string `json:"apn"`
	GT     string `json:"gt"`
	Target string `json:"target"` // "active" (default) or "staged"
}

// SimCandidate is one rule considered during a lookup.
type SimCandidate struct {
	Match    string `json:"match"`
	Peer     string `json:"peer"`
	Priority int    `json:"priority"`
	Name     string `json:"name,omitempty"`
	Selected bool   `json:"selected"`
}

// SimPeer describes the winning rule's peer.
type SimPeer struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Realm   string `json:"realm,omitempty"`
	State   string `json:"state"`
}

// SimResult is the outcome for one key type.
type SimResult struct {
	Input      string         `json:"input"`
	Matched    bool           `json:"matched"`
	Winner     *SimCandidate  `json:"winner,omitempty"`
	Peer       *SimPeer       `json:"peer,omitempty"`
	Reason     string         `json:"reason"`
	Candidates []SimCandidate `json:"candidates"` // least to most specific
	// Allowed is set for IMSI lookups: whether the allowlist admits it.
	Allowed *bool `json:"allowed,omitempty"`
}

// SimResponse bundles per-key results.
type SimResponse struct {
	Target  string     `json:"target"`
	Version uint64     `json:"version,omitempty"` // active version, when target is active
	IMSI    *SimResult `json:"imsi,omitempty"`
	APN     *SimResult `json:"apn,omitempty"`
	GT      *SimResult `json:"gt,omitempty"`
}

// simulate evaluates req against cfg without side effects.
func simulate(cfg *config.Config, reg *peer.Registry, req SimRequest) SimResponse {
	imsi, gt, apn := routing.NewDigitTrie(), routing.NewDigitTrie(), routing.NewAPNMatcher()
	for _, r := range cfg.Routes.IMSI {
		_ = imsi.Insert(toRoute(r)) // config is validated; errors cannot occur
	}
	for _, r := range cfg.Routes.GT {
		_ = gt.Insert(toRoute(r))
	}
	for _, r := range cfg.Routes.APN {
		_ = apn.Insert(toRoute(r))
	}
	resp := SimResponse{}
	if req.IMSI != "" {
		res := toResult(cfg, reg, imsi.Explain(req.IMSI))
		if al, err := allowlist.New(allowlist.Spec{
			CIDRs: cfg.Allowlist.CIDRs, PointCodes: cfg.Allowlist.PointCodes,
			Realms: cfg.Allowlist.Realms, IMSIPrefixes: cfg.Allowlist.IMSIPrefixes,
		}); err == nil {
			ok := al.AllowIMSI(req.IMSI)
			res.Allowed = &ok
		}
		resp.IMSI = &res
	}
	if req.APN != "" {
		res := toResult(cfg, reg, apn.Explain(req.APN))
		resp.APN = &res
	}
	if req.GT != "" {
		res := toResult(cfg, reg, gt.Explain(req.GT))
		resp.GT = &res
	}
	return resp
}

func toRoute(r config.Route) routing.Route {
	return routing.Route{Match: r.Match, Target: r.Peer, Priority: r.Priority, Name: r.Name}
}

func toCandidate(s routing.Step) SimCandidate {
	return SimCandidate{Match: s.Route.Match, Peer: s.Route.Target, Priority: s.Route.Priority, Name: s.Route.Name, Selected: s.Selected}
}

func toResult(cfg *config.Config, reg *peer.Registry, tr routing.Trace) SimResult {
	res := SimResult{Input: tr.Input, Reason: tr.Reason, Candidates: []SimCandidate{}}
	for _, s := range tr.Candidates {
		res.Candidates = append(res.Candidates, toCandidate(s))
	}
	if tr.Matched == nil {
		return res
	}
	res.Matched = true
	w := SimCandidate{Match: tr.Matched.Match, Peer: tr.Matched.Target, Priority: tr.Matched.Priority, Name: tr.Matched.Name, Selected: true}
	res.Winner = &w
	for _, p := range cfg.Peers {
		if p.Name != tr.Matched.Target {
			continue
		}
		sp := &SimPeer{Name: p.Name, Address: p.Address, Realm: p.Realm, State: "unknown"}
		if reg != nil {
			if info, ok := reg.Get(p.Name); ok {
				sp.State = info.State.String()
			}
		}
		res.Peer = sp
	}
	return res
}
