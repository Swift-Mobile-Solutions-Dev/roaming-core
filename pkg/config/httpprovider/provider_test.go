package httpprovider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

const goodYAML = `
peers:
  - name: hub
    address: 192.0.2.10:2123
routes:
  imsi:
    - match: "00101"
      peer: hub
allowlist:
  cidrs: ["198.51.100.0/24"]
`

const goodJSON = `{"peers":[{"name":"hub","address":"192.0.2.10:2123"}],
"routes":{"imsi":[{"match":"00101","peer":"hub"}]},
"allowlist":{"cidrs":["203.0.113.0/24"],"point_codes":[4294967295]}}`

func newProv(t *testing.T, url string, opts ...Option) (*Provider[*config.Config], *config.Store[*config.Config]) {
	t.Helper()
	st := config.NewStore[*config.Config]()
	p, err := NewConfig(url, st, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p, st
}

func TestETagAnd304(t *testing.T) {
	var hits, conditional atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			conditional.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write([]byte(goodYAML))
	}))
	defer srv.Close()
	p, st := newProv(t, srv.URL)
	for i := 0; i < 3; i++ {
		if err := p.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if conditional.Load() != 2 || st.Load().Version != 1 {
		t.Fatalf("conditional=%d version=%d", conditional.Load(), st.Load().Version)
	}
	if !p.Health().Healthy {
		t.Fatal("expected healthy")
	}
}

func TestJSONAndAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" || r.Header.Get("X-Api-Key") != "k" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(goodJSON))
	}))
	defer srv.Close()
	p, st := newProv(t, srv.URL, WithBearerToken("s3cret"), WithHeader("X-Api-Key", "k"))
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := st.Load().Value.Allowlist.PointCodes; len(got) != 1 || got[0] != 4294967295 {
		t.Fatalf("point codes %v", got)
	}
	p2, _ := newProv(t, srv.URL)
	err := p2.Poll(context.Background())
	if se, ok := err.(*StatusError); !ok || se.Code != 401 {
		t.Fatalf("want 401 StatusError, got %v", err)
	}
}

func TestFailClosedRollback(t *testing.T) {
	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			_, _ = w.Write([]byte(goodYAML))
		case 1:
			_, _ = w.Write([]byte("peers: [{name: x")) // malformed
		case 2:
			_, _ = w.Write([]byte(`{"peers":[{"name":"a","address":"192.0.2.1"}],"routes":{"imsi":[{"match":"1","peer":"nope"}]}}`)) // invalid
		case 3:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 4:
			_, _ = w.Write([]byte(strings.Repeat("a", 1000)))
		}
	}))
	defer srv.Close()
	p, st := newProv(t, srv.URL, WithMaxBodySize(500))
	ctx := context.Background()
	if err := p.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	want := st.Load()
	for m := int32(1); m <= 4; m++ {
		mode.Store(m)
		if err := p.Poll(ctx); err == nil {
			t.Fatalf("mode %d: expected error", m)
		}
		if st.Load() != want {
			t.Fatalf("mode %d: snapshot replaced", m)
		}
		h := p.Health()
		if h.Healthy || h.ConsecutiveFailures != uint64(m) {
			t.Fatalf("mode %d: health %+v", m, h)
		}
	}
	if st.Errors() != 4 {
		t.Fatalf("errors=%d", st.Errors())
	}
	mode.Store(0)
	if err := p.Poll(ctx); err != nil || !p.Health().Healthy || st.Load().Version != 1 {
		t.Fatalf("recovery failed: %v", err)
	}
}

func TestTransientThenRecover(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(goodYAML))
	}))
	defer srv.Close()
	p, st := newProv(t, srv.URL, WithInterval(20*time.Millisecond), WithMaxBackoff(40*time.Millisecond))
	if err := p.Start(context.Background()); err == nil {
		t.Fatal("initial failure must be returned")
	}
	// Background loop is only armed after a good initial load; poll manually
	// to prove recovery, then run the loop.
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st.Load() == nil {
		t.Fatal("no snapshot")
	}
}

func TestErrorsDoNotLeakURLSecrets(t *testing.T) {
	st := config.NewStore[*config.Config]()
	p, err := NewConfig("http://127.0.0.1:1/cfg?token=SECRET", st, WithTimeout(200*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	err = p.Poll(context.Background())
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("err=%v", err)
	}
}

func TestBackgroundPollingPicksUpChanges(t *testing.T) {
	var ver atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ver.Load() == 0 {
			_, _ = w.Write([]byte(goodYAML))
			return
		}
		_, _ = w.Write([]byte(strings.Replace(goodYAML, "192.0.2.10:2123", "192.0.2.11:2123", 1)))
	}))
	defer srv.Close()
	p, st := newProv(t, srv.URL, WithInterval(20*time.Millisecond))
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ver.Store(1)
	deadline := time.Now().Add(5 * time.Second)
	for st.Load().Version < 2 {
		if time.Now().After(deadline) {
			t.Fatal("update not picked up")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestNewRejectsBadURL(t *testing.T) {
	for _, u := range []string{"", "ftp://x/y", "http://", "/rel"} {
		if _, err := NewConfig(u, config.NewStore[*config.Config]()); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestBackoffBounds(t *testing.T) {
	p, _ := newProv(t, "http://192.0.2.1/", WithInterval(time.Second), WithMaxBackoff(8*time.Second))
	for i := 0; i < 100; i++ {
		if d := p.delay(0); d < 900*time.Millisecond || d > 1100*time.Millisecond {
			t.Fatalf("healthy delay %v", d)
		}
		if d := p.delay(50); d < 4*time.Second || d > 8*time.Second {
			t.Fatalf("capped delay %v", d)
		}
	}
}

func FuzzDecodeConfig(f *testing.F) {
	f.Add([]byte(goodYAML), "application/yaml")
	f.Add([]byte(goodJSON), "application/json")
	f.Add([]byte("{\n\t\"peers\": []}"), "")
	f.Add([]byte("{"), "application/json")
	f.Add([]byte(""), "")
	f.Fuzz(func(t *testing.T, b []byte, ct string) {
		c, err := DecodeConfig(b, ct)
		if err == nil && c == nil {
			t.Fatal("nil config without error")
		}
		if c != nil {
			_ = c.Validate() // must not panic
		}
	})
}
