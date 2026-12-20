package console

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/allowlist"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/routing"
)

// CrossRequest is a dry-run lookup across all three protocols. Every section
// is optional but at least one key overall is required.
type CrossRequest struct {
	GTP      *GTPQuery      `json:"gtp,omitempty"`
	Diameter *DiameterQuery `json:"diameter,omitempty"`
	SS7      *SS7Query      `json:"ss7,omitempty"`
}

// GTPQuery keys a GTP lookup by IMSI and/or APN.
type GTPQuery struct {
	IMSI string `json:"imsi"`
	APN  string `json:"apn"`
}

// DiameterQuery keys a Diameter lookup by IMSI and/or Destination-Realm.
type DiameterQuery struct {
	IMSI             string `json:"imsi"`
	DestinationRealm string `json:"destination_realm"`
}

// SS7Query keys an SS7 lookup by Global Title, originating Point Code and/or
// MAP operation.
type SS7Query struct {
	GT           string  `json:"gt"`
	PointCode    *uint32 `json:"point_code,omitempty"`
	MAPOperation string  `json:"map_operation"`
}

// Hop is the routing outcome for one key.
type Hop struct {
	Key        string      `json:"key"`
	Input      string      `json:"input"`
	Matched    bool        `json:"matched"`
	Rule       string      `json:"rule,omitempty"`
	Peer       string      `json:"peer,omitempty"`
	Address    string      `json:"address,omitempty"`
	Reason     string      `json:"reason"`
	Candidates []Candidate `json:"candidates"`
	// Allowed is set when the allowlist has an opinion on this key.
	Allowed *bool `json:"allowed,omitempty"`
}

// Candidate is one rule considered, least to most specific.
type Candidate struct {
	Match    string `json:"match"`
	Peer     string `json:"peer"`
	Priority int    `json:"priority"`
	Selected bool   `json:"selected"`
}

// CrossResponse groups hops per protocol.
type CrossResponse struct {
	Version  uint64 `json:"version"`
	GTP      []Hop  `json:"gtp,omitempty"`
	Diameter []Hop  `json:"diameter,omitempty"`
	SS7      []Hop  `json:"ss7,omitempty"`
}

// mapOperations are the MAP operations the simulator recognises. They carry
// no routing state in the shared schema; they are validated and echoed so
// operators can document intent alongside a GT lookup.
var mapOperations = map[string]bool{
	"updatelocation": true, "updategprslocation": true, "cancellocation": true,
	"sendauthenticationinfo": true, "insertsubscriberdata": true, "purgems": true,
	"sendroutinginfoforsm": true, "mt-forwardsm": true, "mo-forwardsm": true,
	"sendroutinginfo": true, "provideroamingnumber": true,
}

type tables struct {
	cfg      *config.Config
	imsi, gt *routing.DigitTrie
	apn      *routing.APNMatcher
	allow    *allowlist.List
}

func buildTables(cfg *config.Config) *tables {
	t := &tables{cfg: cfg, imsi: routing.NewDigitTrie(), gt: routing.NewDigitTrie(), apn: routing.NewAPNMatcher()}
	for _, r := range cfg.Routes.IMSI {
		_ = t.imsi.Insert(toRoute(r)) // config is validated; errors cannot occur
	}
	for _, r := range cfg.Routes.GT {
		_ = t.gt.Insert(toRoute(r))
	}
	for _, r := range cfg.Routes.APN {
		_ = t.apn.Insert(toRoute(r))
	}
	t.allow, _ = allowlist.New(allowlist.Spec{
		CIDRs: cfg.Allowlist.CIDRs, PointCodes: cfg.Allowlist.PointCodes,
		Realms: cfg.Allowlist.Realms, IMSIPrefixes: cfg.Allowlist.IMSIPrefixes,
	})
	return t
}

func toRoute(r config.Route) routing.Route {
	return routing.Route{Match: r.Match, Target: r.Peer, Priority: r.Priority, Name: r.Name}
}

// simulateCross evaluates req against cfg without side effects. It returns
// an error message (suitable for a 400) for malformed input.
func simulateCross(cfg *config.Config, req CrossRequest) (CrossResponse, string) {
	var resp CrossResponse
	t := buildTables(cfg)
	if req.GTP != nil {
		if req.GTP.IMSI != "" {
			h := t.hop("imsi", req.GTP.IMSI, t.imsi.Explain(req.GTP.IMSI))
			h.allowIMSI(t, req.GTP.IMSI)
			resp.GTP = append(resp.GTP, h.Hop)
		}
		if req.GTP.APN != "" {
			resp.GTP = append(resp.GTP, t.hop("apn", req.GTP.APN, t.apn.Explain(req.GTP.APN)).Hop)
		}
	}
	if d := req.Diameter; d != nil {
		if d.IMSI != "" {
			h := t.hop("imsi", d.IMSI, t.imsi.Explain(d.IMSI))
			h.allowIMSI(t, d.IMSI)
			resp.Diameter = append(resp.Diameter, h.Hop)
		}
		if d.DestinationRealm != "" {
			resp.Diameter = append(resp.Diameter, t.realmHop(d.DestinationRealm))
		}
	}
	if s := req.SS7; s != nil {
		if s.GT != "" {
			resp.SS7 = append(resp.SS7, t.hop("gt", s.GT, t.gt.Explain(s.GT)).Hop)
		}
		if s.PointCode != nil {
			ok := t.allow != nil && t.allow.AllowPointCode(*s.PointCode)
			resp.SS7 = append(resp.SS7, Hop{Key: "point_code", Input: strconv.FormatUint(uint64(*s.PointCode), 10), Allowed: &ok, Candidates: []Candidate{},
				Reason: allowReason(ok, "point code")})
		}
		if s.MAPOperation != "" {
			op := strings.ToLower(strings.TrimSpace(s.MAPOperation))
			known := mapOperations[op]
			reason := "recognised MAP operation; routing is decided by the global title"
			if !known {
				reason = "unrecognised MAP operation"
			}
			resp.SS7 = append(resp.SS7, Hop{Key: "map_operation", Input: s.MAPOperation, Matched: known, Reason: reason, Candidates: []Candidate{}})
		}
	}
	if len(resp.GTP)+len(resp.Diameter)+len(resp.SS7) == 0 {
		return resp, "provide at least one key: gtp.imsi, gtp.apn, diameter.imsi, diameter.destination_realm, ss7.gt, ss7.point_code or ss7.map_operation"
	}
	return resp, ""
}

type hopBuilder struct{ Hop }

func (h *hopBuilder) allowIMSI(t *tables, imsi string) {
	if t.allow != nil {
		ok := t.allow.AllowIMSI(imsi)
		h.Allowed = &ok
	}
}

func (t *tables) hop(key, input string, tr routing.Trace) *hopBuilder {
	h := &hopBuilder{Hop{Key: key, Input: input, Reason: tr.Reason, Candidates: []Candidate{}}}
	for _, s := range tr.Candidates {
		h.Candidates = append(h.Candidates, Candidate{Match: s.Route.Match, Peer: s.Route.Target, Priority: s.Route.Priority, Selected: s.Selected})
	}
	if tr.Matched != nil {
		h.Matched, h.Rule, h.Peer = true, tr.Matched.Name, tr.Matched.Target
		for _, p := range t.cfg.Peers {
			if p.Name == tr.Matched.Target {
				h.Address = p.Address
			}
		}
	}
	return h
}

// realmHop resolves a Destination-Realm to the configured peer that serves it
// (case-insensitive, as realms are DNS names) and checks the realm allowlist.
func (t *tables) realmHop(realm string) Hop {
	h := Hop{Key: "destination_realm", Input: realm, Candidates: []Candidate{}, Reason: "no peer serves this realm"}
	for _, p := range t.cfg.Peers {
		if p.Realm != "" && strings.EqualFold(p.Realm, realm) {
			h.Matched, h.Peer, h.Address, h.Reason = true, p.Name, p.Address, "peer realm equals Destination-Realm"
			h.Candidates = append(h.Candidates, Candidate{Match: p.Realm, Peer: p.Name, Selected: true})
			break
		}
	}
	if t.allow != nil {
		ok := t.allow.AllowRealm(realm)
		h.Allowed = &ok
	}
	return h
}

func allowReason(ok bool, what string) string {
	if ok {
		return what + " is on the allowlist"
	}
	return what + " is not on the allowlist"
}

func (c *Console) handleCrossSim(w http.ResponseWriter, r *http.Request) {
	var req CrossRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	snap := c.Store.Load()
	if snap == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "no active configuration loaded")
		return
	}
	resp, msg := simulateCross(snap.Value, req)
	if msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	resp.Version = snap.Version
	writeJSON(w, http.StatusOK, resp)
}
