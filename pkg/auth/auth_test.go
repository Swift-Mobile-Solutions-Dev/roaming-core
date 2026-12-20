package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func req(method, remote string, hdr map[string]string) *http.Request {
	r := httptest.NewRequest(method, "http://admin.example.test/x", nil)
	r.RemoteAddr = remote
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	return r
}

func TestRoles(t *testing.T) {
	if !Admin.Allows(Viewer) || !Operator.Allows(Operator) || Viewer.Allows(Operator) || None.Allows(None) {
		t.Fatal("role ordering wrong")
	}
	if r, err := ParseRole(" Operator "); err != nil || r != Operator {
		t.Fatalf("ParseRole: %v %v", r, err)
	}
	if _, err := ParseRole("root"); err == nil {
		t.Fatal("expected error")
	}
}

func TestDisabledFailsClosedForRemote(t *testing.T) {
	d := Disabled{}
	if p, err := d.Authenticate(req("GET", "127.0.0.1:5000", nil)); err != nil || p.Role != Admin {
		t.Fatalf("loopback: %v %v", p, err)
	}
	if p, err := d.Authenticate(req("GET", "[::1]:5000", nil)); err != nil || p == nil {
		t.Fatalf("loopback v6: %v", err)
	}
	if _, err := d.Authenticate(req("GET", "192.0.2.7:5000", nil)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("remote must be rejected, got %v", err)
	}
	if _, err := (Disabled{AllowRemote: true, Role: Viewer}).Authenticate(req("GET", "192.0.2.7:5000", nil)); err != nil {
		t.Fatal(err)
	}
}

func TestStatic(t *testing.T) {
	if _, err := NewStatic([]Token{{Value: "short", Subject: "x", Role: Viewer}}, nil); err == nil {
		t.Fatal("short token accepted")
	}
	if _, err := NewStatic(nil, nil); err == nil {
		t.Fatal("empty credentials accepted")
	}
	s, err := NewStatic(
		[]Token{{Value: "0123456789abcdef-viewer", Subject: "ci", Role: Viewer}},
		[]User{{Name: "alice", Password: "s3cret-pass", Role: Operator}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.Authenticate(req("GET", "192.0.2.1:1", map[string]string{"Authorization": "Bearer 0123456789abcdef-viewer"}))
	if err != nil || p.Subject != "ci" || p.Role != Viewer {
		t.Fatalf("token: %v %v", p, err)
	}
	if _, err := s.Authenticate(req("GET", "x", map[string]string{"Authorization": "Bearer nope"})); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("unknown token: %v", err)
	}
	r := req("GET", "x", nil)
	r.SetBasicAuth("alice", "s3cret-pass")
	if p, err := s.Authenticate(r); err != nil || p.Role != Operator {
		t.Fatalf("basic: %v %v", p, err)
	}
	r = req("GET", "x", nil)
	r.SetBasicAuth("alice", "wrong")
	if _, err := s.Authenticate(r); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("bad basic: %v", err)
	}
	if _, err := s.Authenticate(req("GET", "x", nil)); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("anon: %v", err)
	}
}

func TestChainPrefersRealError(t *testing.T) {
	s, _ := NewStatic(nil, []User{{Name: "a", Password: "b", Role: Viewer}})
	c := Chain(s, Disabled{})
	r := req("GET", "192.0.2.1:1", nil)
	r.SetBasicAuth("a", "bad")
	if _, err := c.Authenticate(r); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("got %v", err)
	}
}

func TestGuardStatuses(t *testing.T) {
	s, _ := NewStatic([]Token{
		{Value: "viewer-token-0123456", Subject: "v", Role: Viewer},
		{Value: "admin-token-01234567", Subject: "a", Role: Admin},
	}, nil)
	var denied []int
	g := &Guard{Authn: s, OnDeny: func(_ *http.Request, _ *Principal, st int) { denied = append(denied, st) }}
	h := g.Require(Operator, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := FromContext(r.Context())
		if !ok || p.Subject != "a" {
			t.Error("principal missing")
		}
	}))
	cases := []struct {
		hdr  string
		want int
	}{{"", 401}, {"Bearer bogus", 401}, {"Bearer viewer-token-0123456", 403}, {"Bearer admin-token-01234567", 200}}
	for _, c := range cases {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req("GET", "x", map[string]string{"Authorization": c.hdr}))
		if rr.Code != c.want {
			t.Errorf("%q: got %d want %d", c.hdr, rr.Code, c.want)
		}
		if c.want == 401 && rr.Header().Get("WWW-Authenticate") == "" {
			t.Error("missing challenge")
		}
	}
	if len(denied) != 3 {
		t.Fatalf("OnDeny calls = %v", denied)
	}
}

func TestSecurityHeaders(t *testing.T) {
	rr := httptest.NewRecorder()
	SecurityHeaders(http.NotFoundHandler()).ServeHTTP(rr, req("GET", "x", nil))
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Cache-Control"} {
		if rr.Header().Get(h) == "" {
			t.Errorf("missing %s", h)
		}
	}
	if !strings.Contains(rr.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Error("CSP lacks frame-ancestors")
	}
}

func TestCSRF(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	h := CSRF(ok)

	// GET issues the cookie.
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req("GET", "x", nil))
	var cookie *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == CSRFCookie {
			cookie = c
		}
	}
	if cookie == nil || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie not issued: %+v", cookie)
	}

	post := func(mod func(*http.Request)) int {
		r := req("POST", "x", nil)
		mod(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := post(func(*http.Request) {}); c != 403 {
		t.Errorf("no token: %d", c)
	}
	if c := post(func(r *http.Request) { r.AddCookie(cookie); r.Header.Set(CSRFHeader, "wrong") }); c != 403 {
		t.Errorf("wrong token: %d", c)
	}
	if c := post(func(r *http.Request) { r.AddCookie(cookie); r.Header.Set(CSRFHeader, cookie.Value) }); c != 200 {
		t.Errorf("valid: %d", c)
	}
	if c := post(func(r *http.Request) {
		r.AddCookie(cookie)
		r.Header.Set(CSRFHeader, cookie.Value)
		r.Header.Set("Origin", "https://evil.example.test")
	}); c != 403 {
		t.Errorf("cross origin: %d", c)
	}
	if c := post(func(r *http.Request) {
		r.AddCookie(cookie)
		r.Header.Set(CSRFHeader, cookie.Value)
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	}); c != 403 {
		t.Errorf("cross site: %d", c)
	}
	if c := post(func(r *http.Request) { r.Header.Set("Authorization", "Bearer abc") }); c != 200 {
		t.Errorf("bearer exempt: %d", c)
	}
}
