package console

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/httpprovider"
)

const (
	adminTok    = "admin-token-0123456789"
	operatorTok = "operator-token-0123456789"
	viewerTok   = "viewer-token-0123456789"
	pullAny     = "pull-any-token-0123456789"
	pullGTP     = "pull-gtp-token-0123456789"
)

func staticAuth(t *testing.T) auth.Authenticator {
	t.Helper()
	a, err := auth.NewStatic([]auth.Token{
		{Value: adminTok, Subject: "alice", Role: auth.Admin},
		{Value: operatorTok, Subject: "bob", Role: auth.Operator},
		{Value: viewerTok, Subject: "carol", Role: auth.Viewer},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func startConsole(t *testing.T, mutate func(*Options)) (*Console, string) {
	t.Helper()
	dir := t.TempDir()
	o := Options{
		Listen:     "127.0.0.1:0",
		ConfigPath: filepath.Join(dir, "config.yaml"),
		AuditPath:  filepath.Join(dir, "audit.jsonl"),
		Auth:       staticAuth(t),
		PullTokens: []PullToken{{Value: pullAny}, {Service: "gtp-proxy", Value: pullGTP}},
		ScrapeTTL:  0,
	}
	if mutate != nil {
		mutate(&o)
	}
	c, err := Start(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, "http://" + c.Addr
}

func do(t *testing.T, method, url, token string, body any, hdr ...string) (*http.Response, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

// applyConfig stages and applies cfg through the mounted editor API.
func applyConfig(t *testing.T, base, token string, cfg *config.Config) *http.Response {
	t.Helper()
	if resp, b := do(t, "PUT", base+"/editor/api/v1/staged", token, cfg); resp.StatusCode != 200 {
		t.Fatalf("stage: %d %s", resp.StatusCode, b)
	}
	resp, b := do(t, "POST", base+"/editor/api/v1/staged/apply", token, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("apply: %d %s", resp.StatusCode, b)
	}
	return resp
}

func activeConfig(t *testing.T, c *Console) *config.Config {
	t.Helper()
	b, _ := json.Marshal(c.Store.Load().Value)
	var out config.Config
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func TestYAMLApplyAndPull(t *testing.T) {
	c, base := startConsole(t, nil)

	// Pull endpoints: auth matrix.
	url := base + "/api/v1/config/gtp-proxy"
	if resp, _ := do(t, "GET", url, "", nil); resp.StatusCode != 401 {
		t.Fatalf("no token: %d", resp.StatusCode)
	}
	if resp, _ := do(t, "GET", url, viewerTok, nil); resp.StatusCode != 401 {
		t.Fatalf("operator credentials must not pull: %d", resp.StatusCode)
	}
	if resp, _ := do(t, "GET", base+"/api/v1/config/diameter-dra", pullGTP, nil); resp.StatusCode != 403 {
		t.Fatalf("service-bound token on other service: %d", resp.StatusCode)
	}
	if resp, _ := do(t, "GET", base+"/api/v1/config/bogus", pullAny, nil); resp.StatusCode != 404 {
		t.Fatalf("unknown service: %d", resp.StatusCode)
	}
	if resp, _ := do(t, "GET", base+"/config.yaml", pullGTP, nil); resp.StatusCode != 403 {
		t.Fatalf("service-bound token on /config.yaml: %d", resp.StatusCode)
	}

	resp, body := do(t, "GET", url, pullGTP, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("pull: %d", resp.StatusCode)
	}
	etag := resp.Header.Get("ETag")
	if !strings.HasPrefix(etag, `"`) || strings.HasPrefix(etag, "W/") {
		t.Fatalf("want strong etag, got %q", etag)
	}
	if _, err := config.Parse(body); err != nil {
		t.Fatalf("body is not valid config: %v", err)
	}
	// Revalidation.
	if resp, b := do(t, "GET", url, pullGTP, nil, "If-None-Match", etag); resp.StatusCode != 304 || len(b) != 0 {
		t.Fatalf("want 304 with empty body, got %d (%d bytes)", resp.StatusCode, len(b))
	}
	if resp, _ := do(t, "GET", base+"/config.yaml", pullAny, nil, "If-None-Match", `"x", `+etag); resp.StatusCode != 304 {
		t.Fatalf("list/config.yaml revalidation: %d", resp.StatusCode)
	}
	if resp, _ := do(t, "GET", url, pullGTP, nil, "Accept", "application/json"); resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("ETag") == etag {
		t.Fatalf("json representation must have its own etag")
	}

	// Apply a change through the editor; the file and the pulled body follow.
	cfg := activeConfig(t, c)
	cfg.Peers = append(cfg.Peers, config.Peer{Name: "peer-d", Address: "192.0.2.44:2905"})
	cfg.Routes.GT = append(cfg.Routes.GT, config.Route{Match: "+15502", Peer: "peer-d", Name: "gt-15502"})
	applyConfig(t, base, operatorTok, cfg)
	raw, err := os.ReadFile(c.opts.ConfigPath)
	if err != nil || !strings.Contains(string(raw), "peer-d") {
		t.Fatalf("file not updated: %v", err)
	}
	if resp, _ := do(t, "GET", url, pullGTP, nil, "If-None-Match", etag); resp.StatusCode != 200 || resp.Header.Get("ETag") == etag {
		t.Fatalf("stale etag must yield new body: %d", resp.StatusCode)
	}
}

func TestHTTPProviderPullsFromConsole(t *testing.T) {
	c, base := startConsole(t, nil)
	store := config.NewStore[*config.Config]()
	p, err := httpprovider.New(base+"/api/v1/config/ss7-stp", store, httpprovider.DecodeConfig,
		httpprovider.WithBearerToken(pullAny), httpprovider.WithInterval(50*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	if store.Load() == nil {
		t.Fatal("no initial snapshot")
	}
	cfg := activeConfig(t, c)
	cfg.Modes = map[string]bool{"maintenance": true}
	applyConfig(t, base, adminTok, cfg)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := store.Load(); s != nil && s.Value.Modes["maintenance"] {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("daemon did not observe the applied change")
}

func TestSeedConfigOnlyWhenMissing(t *testing.T) {
	dir := t.TempDir()
	seed := filepath.Join(dir, "seed.yaml")
	custom := "peers:\n  - {name: only, address: 203.0.113.9:2123}\nroutes: {imsi: [], gt: [], apn: []}\nallowlist: {cidrs: [], point_codes: [], realms: [], imsi_prefixes: []}\n"
	if err := os.WriteFile(seed, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "state", "config.yaml")
	c, _ := startConsole(t, func(o *Options) { o.ConfigPath, o.SeedPath = cfgPath, seed })
	if got := c.Store.Load().Value.Peers; len(got) != 1 || got[0].Name != "only" {
		t.Fatalf("seed not used: %+v", got)
	}
	_ = c.Close()
	// An existing file must never be overwritten by the seed.
	if err := os.WriteFile(cfgPath, []byte(strings.ReplaceAll(custom, "only", "edited")), 0o600); err != nil {
		t.Fatal(err)
	}
	c2, _ := startConsole(t, func(o *Options) { o.ConfigPath, o.SeedPath = cfgPath, seed })
	if got := c2.Store.Load().Value.Peers; got[0].Name != "edited" {
		t.Fatalf("existing config overwritten: %+v", got)
	}
}

func TestPullDisabledWithoutTokens(t *testing.T) {
	_, base := startConsole(t, func(o *Options) { o.PullTokens = nil })
	if resp, _ := do(t, "GET", base+"/config.yaml", adminTok, nil); resp.StatusCode == 200 {
		t.Fatal("config pull must be disabled when no pull token is configured")
	}
}

func TestRBACAndAudit(t *testing.T) {
	c, base := startConsole(t, nil)
	cfg := activeConfig(t, c)

	if resp, _ := do(t, "PUT", base+"/editor/api/v1/staged", viewerTok, cfg); resp.StatusCode != 403 {
		t.Fatalf("viewer stage: %d", resp.StatusCode)
	}
	if resp, _ := do(t, "GET", base+"/api/v1/fleet", "", nil); resp.StatusCode != 401 {
		t.Fatalf("anonymous fleet: %d", resp.StatusCode)
	}
	if resp, _ := do(t, "GET", base+"/api/v1/fleet", viewerTok, nil); resp.StatusCode != 200 {
		t.Fatalf("viewer fleet: %d", resp.StatusCode)
	}
	if resp, _ := do(t, "GET", base+"/api/v1/audit/history", operatorTok, nil); resp.StatusCode != 403 {
		t.Fatalf("operator audit history: %d", resp.StatusCode)
	}
	cfg.Modes = map[string]bool{"maintenance": true}
	applyConfig(t, base, operatorTok, cfg)

	resp, body := do(t, "GET", base+"/api/v1/audit/history", adminTok, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("audit history: %d %s", resp.StatusCode, body)
	}
	var out struct {
		Entries []struct{ Actor, Action, Outcome string }
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range out.Entries {
		seen[e.Actor+"/"+e.Action+"/"+e.Outcome] = true
	}
	for _, want := range []string{"carol/login/ok", "bob/apply/ok", "bob/login/ok", "unauthenticated/access/denied", "carol/access/denied"} {
		if !seen[want] {
			t.Errorf("audit missing %q; have %v", want, seen)
		}
	}
	// The file itself is persistent, owner-only and holds no tokens.
	fi, err := os.Stat(c.opts.AuditPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("audit file: %v %v", err, fi)
	}
	raw, _ := os.ReadFile(c.opts.AuditPath)
	for _, tok := range []string{adminTok, operatorTok, viewerTok} {
		if bytes.Contains(raw, []byte(tok)) {
			t.Fatal("audit log leaks a credential")
		}
	}
}

func TestLoginAuditedOncePerWindow(t *testing.T) {
	c, base := startConsole(t, nil)
	for i := 0; i < 5; i++ {
		do(t, "GET", base+"/api/v1/fleet", viewerTok, nil)
	}
	n := 0
	for _, e := range c.Audit().List(0) {
		if e.Action == "login" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want 1 login entry, got %d", n)
	}
}

func TestSQLiteBackend(t *testing.T) {
	dir := t.TempDir()
	c, base := startConsole(t, func(o *Options) {
		o.Backend, o.SQLDriver = BackendSQL, "sqlite"
		o.SQLDSN = "file:" + filepath.Join(dir, "c.db") + "?_pragma=busy_timeout(5000)"
		o.ConfigPath = ""
	})
	cfg := activeConfig(t, c)
	cfg.Modes = map[string]bool{"maintenance": true}
	applyConfig(t, base, adminTok, cfg)
	if resp, body := do(t, "GET", base+"/api/v1/config/gtp-proxy", pullAny, nil); resp.StatusCode != 200 || !strings.Contains(string(body), "maintenance") {
		t.Fatalf("pull after sql apply: %d %s", resp.StatusCode, body)
	}
	if resp, _ := do(t, "GET", base+"/readyz", "", nil); resp.StatusCode != 200 {
		t.Fatalf("readyz: %d", resp.StatusCode)
	}
}

func TestStartValidation(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]Options{
		"no auth":         {ConfigPath: filepath.Join(dir, "a.yaml")},
		"bad backend":     {Auth: auth.Disabled{}, Backend: "mongo"},
		"sql without dsn": {Auth: auth.Disabled{}, Backend: BackendSQL},
		"bad daemon":      {Auth: auth.Disabled{}, ConfigPath: filepath.Join(dir, "b.yaml"), Daemons: []Daemon{{Name: "nope", AdminURL: "http://192.0.2.1"}}},
		"bad pull svc":    {Auth: auth.Disabled{}, ConfigPath: filepath.Join(dir, "c.yaml"), PullTokens: []PullToken{{Service: "x", Value: pullAny}}},
		"short pull tok":  {Auth: auth.Disabled{}, ConfigPath: filepath.Join(dir, "d.yaml"), PullTokens: []PullToken{{Value: "short"}}},
	}
	for name, o := range cases {
		o.Listen = "127.0.0.1:0"
		if c, err := Start(context.Background(), o); err == nil {
			_ = c.Close()
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestSQLDSNNeverInErrors(t *testing.T) {
	dsn := "postgres://svc:hunter2-secret@192.0.2.1:1/db?connect_timeout=1"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := Start(ctx, Options{Listen: "127.0.0.1:0", Auth: auth.Disabled{}, Backend: BackendSQL, SQLDriver: "pgx", SQLDSN: dsn})
	if err == nil {
		t.Fatal("expected failure")
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error leaks DSN credentials: %v", err)
	}
}
