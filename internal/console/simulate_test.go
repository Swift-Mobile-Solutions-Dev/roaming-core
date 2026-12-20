package console

import (
	"encoding/json"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

func seedConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Parse(seedYAML)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestSimulateCross(t *testing.T) {
	cfg := seedConfig(t)
	pc := uint32(1001)
	badPC := uint32(4242)
	resp, msg := simulateCross(cfg, CrossRequest{
		GTP:      &GTPQuery{IMSI: "001010123456789", APN: "internet"},
		Diameter: &DiameterQuery{IMSI: "999990000000001", DestinationRealm: "EPC.mnc001.mcc001.3gppnetwork.org"},
		SS7:      &SS7Query{GT: "+155501234", PointCode: &pc, MAPOperation: "updateLocation"},
	})
	if msg != "" {
		t.Fatal(msg)
	}
	if len(resp.GTP) != 2 || len(resp.Diameter) != 2 || len(resp.SS7) != 3 {
		t.Fatalf("hops: %d %d %d", len(resp.GTP), len(resp.Diameter), len(resp.SS7))
	}
	// Longest prefix wins: 001010123 -> peer-b beats 00101 -> peer-a.
	if h := resp.GTP[0]; !h.Matched || h.Peer != "peer-b" || h.Address != "198.51.100.20:2123" || h.Allowed == nil || !*h.Allowed {
		t.Errorf("gtp imsi: %+v", h)
	}
	if h := resp.GTP[1]; h.Peer != "peer-a" {
		t.Errorf("gtp apn: %+v", h)
	}
	if h := resp.Diameter[0]; h.Peer != "peer-c" {
		t.Errorf("diameter imsi: %+v", h)
	}
	if h := resp.Diameter[1]; !h.Matched || h.Peer != "peer-a" || h.Allowed == nil || !*h.Allowed {
		t.Errorf("diameter realm (case-insensitive): %+v", h)
	}
	if h := resp.SS7[0]; h.Peer != "peer-b" { // +155501 beats +1555
		t.Errorf("ss7 gt: %+v", h)
	}
	if h := resp.SS7[1]; h.Allowed == nil || !*h.Allowed {
		t.Errorf("ss7 point code on allowlist: %+v", h)
	}
	if h := resp.SS7[2]; !h.Matched {
		t.Errorf("map op: %+v", h)
	}

	miss, _ := simulateCross(cfg, CrossRequest{
		Diameter: &DiameterQuery{DestinationRealm: "unknown.example.org"},
		SS7:      &SS7Query{GT: "+4400", PointCode: &badPC, MAPOperation: "frobnicate"},
		GTP:      &GTPQuery{IMSI: "310150123456789"},
	})
	if h := miss.Diameter[0]; h.Matched || h.Allowed == nil || *h.Allowed {
		t.Errorf("unknown realm: %+v", h)
	}
	if h := miss.SS7[0]; h.Matched {
		t.Errorf("gt miss: %+v", h)
	}
	if h := miss.SS7[1]; h.Allowed == nil || *h.Allowed {
		t.Errorf("point code not allowed: %+v", h)
	}
	if h := miss.SS7[2]; h.Matched {
		t.Errorf("unknown map op: %+v", h)
	}
	if h := miss.GTP[0]; h.Matched || h.Allowed == nil || *h.Allowed {
		t.Errorf("non-allowlisted imsi: %+v", h)
	}
}

func TestSimulateCrossEmpty(t *testing.T) {
	if _, msg := simulateCross(seedConfig(t), CrossRequest{GTP: &GTPQuery{}}); msg == "" {
		t.Fatal("empty request must be rejected")
	}
}

func TestCrossSimAPI(t *testing.T) {
	_, base := startConsole(t, nil)
	url := base + "/api/v1/simulate/cross"
	if resp, _ := do(t, "POST", url, "", map[string]any{"gtp": map[string]string{"apn": "internet"}}); resp.StatusCode != 401 {
		t.Fatalf("anonymous: %d", resp.StatusCode)
	}
	resp, body := do(t, "POST", url, viewerTok, map[string]any{"ss7": map[string]any{"gt": "+155501234", "point_code": 1001}})
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	var out CrossResponse
	if err := json.Unmarshal(body, &out); err != nil || out.Version == 0 || len(out.SS7) != 2 || out.SS7[0].Peer != "peer-b" {
		t.Fatalf("%v %s", err, body)
	}
	for name, b := range map[string]any{
		"empty":         map[string]any{},
		"unknown field": map[string]any{"gtp": map[string]string{"imsi": "00101"}, "bogus": 1},
	} {
		if resp, _ := do(t, "POST", url, viewerTok, b); resp.StatusCode != 400 {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
}
