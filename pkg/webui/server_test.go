package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
)

const (
	tokViewer   = "Bearer viewer-token-0123456"
	tokOperator = "Bearer operator-token-01234"
	tokAdmin    = "Bearer admin-token-012345678"
)

const baseYAML = `
peers:
  - {name: peer-a, address: "192.0.2.10:3868"}
  - {name: peer-b, address: "198.51.100.20:2123"}
  - {name: peer-c, address: "203.0.113.30:2905"}
routes:
  imsi:
    - {match: "00101", peer: peer-a, name: plmn}
    - {match: "001010123", peer: peer-b, name: range}
  gt:
    - {match: "+1555", peer: peer-a, name: gt1}
  apn:
    - {match: internet, peer: peer-a}
    - {match: "*.gprs", peer: peer-b}
    - {match: "*", peer: peer-c}
allowlist:
  cidrs: [192.0.2.0/24]
  imsi_prefixes: ["00101"]
`

type fixture struct {
	srv     *Server
	store   *config.Store[*config.Config]
	reg     *peer.Registry
	applied [][]byte
	applyMu sync.Mutex
	applyFn func() error
	sink    []Entry
}

func newFixture(t *testing.T, writable bool) *fixture {
	t.Helper()
	f := &fixture{store: config.NewStore[*config.Config](), reg: peer.NewRegistry()}
	cfg, err := config.Parse([]byte(baseYAML))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Update(cfg, []byte(baseYAML)); err != nil {
		t.Fatal(err)
	}
	f.reg.SetState("peer-a", peer.Up)
	f.reg.ObserveRTT("peer-a", 12*time.Millisecond)
	f.reg.RecordRestart("peer-a")
	authn, err := auth.NewStatic([]auth.Token{
		{Value: tokViewer[7:], Subject: "vera", Role: auth.Viewer},
		{Value: tokOperator[7:], Subject: "oscar", Role: auth.Operator},
		{Value: tokAdmin[7:], Subject: "ada", Role: auth.Admin},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{Store: f.store, Auth: authn, Peers: f.reg, AuditSink: func(e Entry) {
		f.applyMu.Lock()
		f.sink = append(f.sink, e)
		f.applyMu.Unlock()
	}}
	if writable {
		opts.Applier = ApplierFunc(func(_ context.Context, _ *config.Config, raw []byte) error {
			if f.applyFn != nil {
				if err := f.applyFn(); err != nil {
					return err
				}
			}
			f.applyMu.Lock()
			f.applied = append(f.applied, raw)
			f.applyMu.Unlock()
			return nil
		})
	}
	f.srv, err = New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) do(method, path, token string, body any) *httptest.ResponseRecorder {
	var rd bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = *bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, "http://admin.example.test"+path, &rd)
	r.RemoteAddr = "192.0.2.50:4000"
	if token != "" {
		r.Header.Set("Authorization", token)
	}
	w := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(w, r)
	return w
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return v
}

func activeCfg(t *testing.T, f *fixture) config.Config {
	t.Helper()
	w := f.do("GET", "/api/v1/config", tokViewer, nil)
	return decode[struct{ Config config.Config }](t, w).Config
}

func TestRBACEnforcement(t *testing.T) {
	f := newFixture(t, true)
	cases := []struct {
		method, path, token string
		want                int
	}{
		{"GET", "/api/v1/peers", "", 401},
		{"GET", "/api/v1/peers", "Bearer bogus-bogus-bogus", 401},
		{"GET", "/", "", 401},
		{"GET", "/api/v1/peers", tokViewer, 200},
		{"GET", "/api/v1/config", tokViewer, 200},
		{"POST", "/api/v1/simulate", tokViewer, 400}, // allowed; empty body is a client error
		{"PUT", "/api/v1/staged", tokViewer, 403},
		{"DELETE", "/api/v1/staged", tokViewer, 403},
		{"POST", "/api/v1/staged/apply", tokViewer, 403},
		{"GET", "/api/v1/audit", tokViewer, 403},
		{"GET", "/api/v1/audit", tokOperator, 403},
		{"POST", "/api/v1/staged/apply", tokOperator, 409}, // allowed; nothing staged
		{"GET", "/api/v1/audit", tokAdmin, 200},
		{"GET", "/api/v1/audit", "", 401},
	}
	for _, c := range cases {
		if got := f.do(c.method, c.path, c.token, nil).Code; got != c.want {
			t.Errorf("%s %s [%.14s]: got %d want %d", c.method, c.path, c.token, got, c.want)
		}
	}
	w := f.do("GET", "/api/v1/peers", "", nil)
	if w.Header().Get("WWW-Authenticate") == "" {
		t.Error("401 lacks WWW-Authenticate")
	}
	if w.Header().Get("Content-Security-Policy") == "" {
		t.Error("security headers missing")
	}
	// Denials are audited.
	var denied int
	for _, e := range f.srv.Audit().List(0) {
		if e.Outcome == OutcomeDenied {
			denied++
		}
	}
	if denied < 6 {
		t.Errorf("expected denials audited, got %d", denied)
	}
}

func TestBrowserWritesNeedCSRF(t *testing.T) {
	f := newFixture(t, true)
	authn, _ := auth.NewStatic(nil, []auth.User{{Name: "oscar", Password: "pw-pw-pw-pw", Role: auth.Operator}})
	srv, err := New(Options{Store: f.store, Auth: authn, Applier: f.srv.opts.Applier})
	if err != nil {
		t.Fatal(err)
	}
	send := func(mod func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest("DELETE", "http://admin.example.test/api/v1/staged", nil)
		r.SetBasicAuth("oscar", "pw-pw-pw-pw")
		mod(r)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w
	}
	if w := send(func(*http.Request) {}); w.Code != 403 {
		t.Fatalf("basic-auth write without CSRF: %d", w.Code)
	}
	ok := send(func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: auth.CSRFCookie, Value: "abc"})
		r.Header.Set(auth.CSRFHeader, "abc")
	})
	if ok.Code != 200 {
		t.Fatalf("basic-auth write with CSRF: %d %s", ok.Code, ok.Body)
	}
	// Challenge advertises Basic when users are configured.
	r := httptest.NewRequest("GET", "http://admin.example.test/api/v1/peers", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	if !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Basic") {
		t.Errorf("challenge = %q", w.Header().Get("WWW-Authenticate"))
	}
}

func TestPeersHealth(t *testing.T) {
	f := newFixture(t, true)
	f.reg.Register("orphan")
	w := f.do("GET", "/api/v1/peers", tokViewer, nil)
	got := decode[struct{ Peers []peerView }](t, w).Peers
	if len(got) != 4 {
		t.Fatalf("peers = %+v", got)
	}
	a := got[0]
	if a.Name != "peer-a" || a.State != "up" || a.RTTMs != 12 || a.Restarts != 1 || !a.InConfig || a.LastSeen == nil {
		t.Errorf("peer-a = %+v", a)
	}
	if got[1].State != "down" || got[3].Name != "orphan" || got[3].InConfig {
		t.Errorf("others = %+v %+v", got[1], got[3])
	}
}

func sim(t *testing.T, f *fixture, req SimRequest) SimResponse {
	t.Helper()
	w := f.do("POST", "/api/v1/simulate", tokViewer, req)
	if w.Code != 200 {
		t.Fatalf("simulate: %d %s", w.Code, w.Body)
	}
	return decode[SimResponse](t, w)
}

func TestDryRunSimulatorAccuracy(t *testing.T) {
	f := newFixture(t, true)
	r := sim(t, f, SimRequest{IMSI: "001010123456789", APN: "Internet", GT: "+155501234"})
	if r.Target != "active" || r.Version != 1 {
		t.Errorf("target/version = %s/%d", r.Target, r.Version)
	}
	// Longest prefix wins: 001010123 (range -> peer-b) over 00101 (plmn).
	if r.IMSI == nil || !r.IMSI.Matched || r.IMSI.Winner.Name != "range" || r.IMSI.Winner.Peer != "peer-b" {
		t.Fatalf("imsi = %+v", r.IMSI)
	}
	if len(r.IMSI.Candidates) != 2 || r.IMSI.Candidates[0].Name != "plmn" || !r.IMSI.Candidates[1].Selected {
		t.Errorf("imsi trace = %+v", r.IMSI.Candidates)
	}
	if r.IMSI.Allowed == nil || !*r.IMSI.Allowed {
		t.Error("imsi should be allowlisted")
	}
	if r.IMSI.Peer == nil || r.IMSI.Peer.Address != "198.51.100.20:2123" || r.IMSI.Peer.State != "unknown" { // peer-b is not in the health registry
		t.Errorf("imsi peer = %+v", r.IMSI.Peer)
	}
	if r.APN.Winner.Match != "internet" || r.APN.Winner.Peer != "peer-a" || len(r.APN.Candidates) != 2 { // exact + catch-all
		t.Errorf("apn = %+v", r.APN)
	}
	if r.GT.Winner.Peer != "peer-a" || r.GT.Winner.Match != "1555" {
		t.Errorf("gt = %+v", r.GT)
	}
	if r2 := sim(t, f, SimRequest{APN: "foo.gprs"}); r2.APN.Winner.Peer != "peer-b" {
		t.Errorf("wildcard apn = %+v", r2.APN.Winner)
	}
	if r2 := sim(t, f, SimRequest{APN: "other.example"}); r2.APN.Winner.Peer != "peer-c" {
		t.Errorf("catch-all apn = %+v", r2.APN.Winner)
	}
	// Unrouted, non-allowlisted IMSI.
	miss := sim(t, f, SimRequest{IMSI: "999990000000001"})
	if miss.IMSI.Matched || miss.IMSI.Reason != "no matching route" || *miss.IMSI.Allowed {
		t.Errorf("miss = %+v", miss.IMSI)
	}
	if w := f.do("POST", "/api/v1/simulate", tokViewer, SimRequest{IMSI: "1", Target: "bogus"}); w.Code != 400 {
		t.Errorf("bad target: %d", w.Code)
	}
	if w := f.do("POST", "/api/v1/simulate", tokViewer, SimRequest{IMSI: "1", Target: "staged"}); w.Code != 404 {
		t.Errorf("no staged: %d", w.Code)
	}
}

func TestStageDiffApplyAtomic(t *testing.T) {
	f := newFixture(t, true)
	cfg := activeCfg(t, f)
	cfg.Routes.IMSI = append(cfg.Routes.IMSI, config.Route{Match: "0010199", Peer: "peer-c", Name: "new"})
	cfg.Modes = map[string]bool{"maintenance": true}

	w := f.do("PUT", "/api/v1/staged", tokOperator, cfg)
	if w.Code != 200 {
		t.Fatalf("stage: %d %s", w.Code, w.Body)
	}
	// Staging alone must not change the active config or persist anything.
	if v := f.store.Load().Version; v != 1 || len(f.applied) != 0 {
		t.Fatalf("staging leaked: version=%d applied=%d", v, len(f.applied))
	}
	if got := activeCfg(t, f); len(got.Routes.IMSI) != 2 {
		t.Fatal("active config changed by staging")
	}

	d := decode[struct {
		Stale bool
		Diff  Diff
	}](t, f.do("GET", "/api/v1/staged/diff", tokViewer, nil))
	if !d.Diff.Changed || d.Stale || d.Diff.Added < 2 || d.Diff.Removed != 0 {
		t.Fatalf("diff = %+v", d)
	}
	if strings.Join(d.Diff.Sections, ",") != "routes.imsi,modes" {
		t.Errorf("sections = %v", d.Diff.Sections)
	}
	var sawNew bool
	for _, l := range d.Diff.Lines {
		sawNew = sawNew || (strings.HasPrefix(l, "+") && strings.Contains(l, "0010199"))
	}
	if !sawNew {
		t.Errorf("diff lines lack the new route: %v", d.Diff.Lines)
	}

	// Simulator can evaluate staged vs active before committing.
	st := f.do("POST", "/api/v1/simulate", tokViewer, SimRequest{IMSI: "001019912345678", Target: "staged"})
	if r := decode[SimResponse](t, st); r.IMSI.Winner.Name != "new" || r.IMSI.Winner.Peer != "peer-c" {
		t.Errorf("staged sim = %+v", r.IMSI)
	}
	if r := sim(t, f, SimRequest{IMSI: "001019912345678"}); r.IMSI.Winner.Name != "plmn" {
		t.Errorf("active sim changed: %+v", r.IMSI.Winner)
	}

	w = f.do("POST", "/api/v1/staged/apply", tokOperator, nil)
	if w.Code != 200 {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	snap := f.store.Load()
	if snap.Version != 2 || len(snap.Value.Routes.IMSI) != 3 || !snap.Value.Modes["maintenance"] {
		t.Fatalf("snapshot after apply: v%d %+v", snap.Version, snap.Value.Routes.IMSI)
	}
	if len(f.applied) != 1 || !strings.Contains(string(f.applied[0]), "0010199") {
		t.Fatalf("applied = %q", f.applied)
	}
	if r := sim(t, f, SimRequest{IMSI: "001019912345678"}); r.IMSI.Winner.Name != "new" {
		t.Errorf("active sim after apply: %+v", r.IMSI.Winner)
	}
	if w := f.do("GET", "/api/v1/staged", tokViewer, nil); w.Code != 404 {
		t.Errorf("staged should be cleared: %d", w.Code)
	}
}

func TestValidationRejection(t *testing.T) {
	f := newFixture(t, true)
	bad := activeCfg(t, f)
	bad.Routes.APN = append(bad.Routes.APN, config.Route{Match: "x", Peer: "ghost"})
	w := f.do("PUT", "/api/v1/staged", tokOperator, bad)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "unknown peer") {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if f.do("GET", "/api/v1/staged", tokViewer, nil).Code != 404 {
		t.Error("invalid config must not be staged")
	}
	for _, body := range []string{`{"peers": 5}`, `{"bogus": true}`, `{} {}`} {
		r := httptest.NewRequest("PUT", "/api/v1/staged", strings.NewReader(body))
		r.RemoteAddr = "192.0.2.50:1"
		r.Header.Set("Authorization", tokOperator)
		rr := httptest.NewRecorder()
		f.srv.Handler().ServeHTTP(rr, r)
		if rr.Code != 400 {
			t.Errorf("body %q: %d", body, rr.Code)
		}
	}
	if f.store.Load().Version != 1 || len(f.applied) != 0 {
		t.Error("active config must be untouched")
	}
	var failed bool
	for _, e := range f.srv.Audit().List(0) {
		failed = failed || (e.Action == "stage" && e.Outcome == OutcomeFailed && strings.Contains(e.Summary, "unknown peer"))
	}
	if !failed {
		t.Error("rejection not audited")
	}
}

func TestApplyFailureKeepsActive(t *testing.T) {
	f := newFixture(t, true)
	cfg := activeCfg(t, f)
	cfg.Peers = append(cfg.Peers, config.Peer{Name: "peer-d", Address: "192.0.2.99:3868"})
	f.do("PUT", "/api/v1/staged", tokOperator, cfg)
	f.applyFn = func() error { return errors.New("disk full postgres://user:hunter2@db.example.test/x") }
	w := f.do("POST", "/api/v1/staged/apply", tokOperator, nil)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("got %d", w.Code)
	}
	if f.store.Load().Version != 1 || len(f.store.Load().Value.Peers) != 3 {
		t.Fatal("snapshot changed despite persistence failure")
	}
	if f.do("GET", "/api/v1/staged", tokViewer, nil).Code != 200 {
		t.Error("staged draft should be retained for retry")
	}
	for _, e := range f.srv.Audit().List(0) {
		if strings.Contains(e.Summary, "hunter2") {
			t.Fatalf("secret leaked to audit: %q", e.Summary)
		}
	}
	f.applyFn = nil
	if w := f.do("POST", "/api/v1/staged/apply", tokOperator, nil); w.Code != 200 {
		t.Fatalf("retry: %d %s", w.Code, w.Body)
	}
}

func TestStaleStagingRejected(t *testing.T) {
	f := newFixture(t, true)
	cfg := activeCfg(t, f)
	cfg.Modes = map[string]bool{"x": true}
	f.do("PUT", "/api/v1/staged", tokOperator, cfg)
	// Someone else reloads the config underneath us.
	other, _ := config.Parse([]byte(baseYAML))
	if _, err := f.store.Update(other, []byte("v2")); err != nil {
		t.Fatal(err)
	}
	d := decode[struct{ Stale bool }](t, f.do("GET", "/api/v1/staged/diff", tokViewer, nil))
	if !d.Stale {
		t.Error("diff should flag stale staging")
	}
	if w := f.do("POST", "/api/v1/staged/apply", tokOperator, nil); w.Code != http.StatusConflict {
		t.Fatalf("got %d", w.Code)
	}
	if f.store.Load().Version != 2 || len(f.applied) != 0 {
		t.Error("stale apply must not write")
	}
}

func TestReadOnlyBackend(t *testing.T) {
	f := newFixture(t, false)
	if w := f.do("GET", "/api/v1/config", tokViewer, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"writable":false`) {
		t.Errorf("config view: %d %s", w.Code, w.Body)
	}
	cfg := activeCfg(t, f)
	if w := f.do("PUT", "/api/v1/staged", tokAdmin, cfg); w.Code != 403 {
		t.Errorf("stage on read-only: %d", w.Code)
	}
	if w := f.do("POST", "/api/v1/staged/apply", tokAdmin, nil); w.Code != 403 {
		t.Errorf("apply on read-only: %d", w.Code)
	}
	if r := sim(t, f, SimRequest{APN: "internet"}); !r.APN.Matched {
		t.Error("simulator must work read-only")
	}
}

func TestAuditRecording(t *testing.T) {
	f := newFixture(t, true)
	cfg := activeCfg(t, f)
	cfg.Allowlist.Realms = []string{"epc.example.test"}
	f.do("PUT", "/api/v1/staged", tokOperator, cfg)
	f.do("DELETE", "/api/v1/staged", tokOperator, nil)
	f.do("PUT", "/api/v1/staged", tokOperator, cfg)
	f.do("POST", "/api/v1/staged/apply", tokOperator, nil)
	// Simulating with a real-looking IMSI must not put it in the audit log.
	sim(t, f, SimRequest{IMSI: "001010123456789"})

	w := f.do("GET", "/api/v1/audit?limit=3", tokAdmin, nil)
	entries := decode[struct{ Entries []Entry }](t, w).Entries
	if len(entries) != 3 {
		t.Fatalf("limit: %d", len(entries))
	}
	apply := entries[0]
	if apply.Action != "apply" || apply.Outcome != OutcomeOK || apply.Actor != "oscar" || apply.Role != "operator" ||
		apply.Version != 2 || !strings.Contains(apply.Summary, "allowlist") || apply.Time.IsZero() || apply.Remote != "192.0.2.50" {
		t.Errorf("apply entry = %+v", apply)
	}
	if entries[1].Action != "stage" || entries[2].Action != "discard" {
		t.Errorf("order = %s, %s", entries[1].Action, entries[2].Action)
	}
	all, _ := json.Marshal(f.srv.Audit().List(0))
	if strings.Contains(string(all), "001010123456789") {
		t.Error("IMSI present in audit log")
	}
	if len(f.sink) < 4 {
		t.Errorf("sink received %d entries", len(f.sink))
	}
	if w := f.do("GET", "/api/v1/audit?limit=abc", tokAdmin, nil); w.Code != 400 {
		t.Errorf("bad limit: %d", w.Code)
	}
}

func TestAuditRingBounded(t *testing.T) {
	a := newAudit(3, nil, nil, time.Now)
	for i := 0; i < 5; i++ {
		a.Record(Entry{Action: string(rune('a' + i))})
	}
	got := a.List(0)
	if len(got) != 3 || got[0].Action != "e" || got[2].Action != "c" || got[0].ID != 5 {
		t.Errorf("ring = %+v", got)
	}
}

func TestRedact(t *testing.T) {
	cases := map[string]string{
		"dial postgres://app:s3cr3t@db.example.test:5432/x failed": "dial postgres://***@db.example.test:5432/x failed",
		"Authorization: Bearer abc.def.ghi":                        "Authorization: Bearer ***",
		`password=hunter2 other`:                                   "password=*** other",
		`{"token": "abc123"}`:                                      `{"token": ***}`,
		"imsi 001010123456789 rejected":                            "imsi 00101********** rejected",
		"nothing sensitive":                                        "nothing sensitive",
	}
	for in, want := range cases {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
	if MaskIMSI("001010123456789") != "00101***" {
		t.Error("MaskIMSI")
	}
}

func TestStaticAssetsEmbedded(t *testing.T) {
	f := newFixture(t, true)
	for path, ctype := range map[string]string{"/": "text/html", "/app.js": "javascript", "/style.css": "text/css"} {
		w := f.do("GET", path, tokViewer, nil)
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), ctype) {
			t.Errorf("%s: %d %s", path, w.Code, w.Header().Get("Content-Type"))
		}
		if c := w.Header().Get("Content-Security-Policy"); !strings.Contains(c, "default-src 'none'") {
			t.Errorf("%s: CSP = %q", path, c)
		}
	}
	html := f.do("GET", "/", tokViewer, nil).Body.String()
	if strings.Contains(html, "http://") || strings.Contains(html, "https://") || strings.Contains(html, "<script>") {
		t.Error("index must not reference external or inline resources")
	}
}

func TestYAMLFileApplier(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(baseYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, true)
	f.srv.opts.Applier = YAMLFileApplier(path)
	cfg := activeCfg(t, f)
	cfg.Modes = map[string]bool{"drain": true}
	f.do("PUT", "/api/v1/staged", tokOperator, cfg)
	if w := f.do("POST", "/api/v1/staged/apply", tokOperator, nil); w.Code != 200 {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := config.Parse(b)
	if err != nil || parsed.Validate() != nil || !parsed.Modes["drain"] {
		t.Fatalf("file not updated correctly: %v\n%s", err, b)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("temp files left behind: %d entries", len(entries))
	}
}

func TestNewRequiresDependencies(t *testing.T) {
	if _, err := New(Options{Auth: auth.Disabled{}}); err == nil {
		t.Error("missing store accepted")
	}
	if _, err := New(Options{Store: config.NewStore[*config.Config]()}); err == nil {
		t.Error("missing auth accepted")
	}
}

func TestDisabledAuthLoopbackOnly(t *testing.T) {
	st := config.NewStore[*config.Config]()
	srv, _ := New(Options{Store: st, Auth: auth.Disabled{}})
	for remote, want := range map[string]int{"127.0.0.1:1": 503, "192.0.2.5:1": 401} {
		r := httptest.NewRequest("GET", "/api/v1/config", nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		if w.Code != want { // 503: authenticated but no snapshot loaded yet
			t.Errorf("%s: got %d want %d", remote, w.Code, want)
		}
	}
}

func TestConcurrentStageApplyRaceFree(t *testing.T) {
	f := newFixture(t, true)
	cfg := activeCfg(t, f)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				f.do("PUT", "/api/v1/staged", tokOperator, cfg)
				f.do("POST", "/api/v1/staged/apply", tokOperator, nil)
				f.do("POST", "/api/v1/simulate", tokViewer, SimRequest{APN: "internet"})
				f.do("GET", "/api/v1/status", tokViewer, nil)
			}
		}()
	}
	wg.Wait()
}
