package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type oidcFixture struct {
	srv   *httptest.Server
	key   *rsa.PrivateKey
	kid   atomic.Value // string served in JWKS
	hits  atomic.Int32
	clock atomic.Int64
}

func (f *oidcFixture) now() time.Time { return time.Unix(f.clock.Load(), 0) }

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newFixture(t *testing.T) *oidcFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &oidcFixture{key: key}
	f.kid.Store("k1")
	f.clock.Store(1_800_000_000)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": f.srv.URL, "jwks_uri": f.srv.URL + "/jwks"})
		case "/jwks":
			f.hits.Add(1)
			e := big.NewInt(int64(key.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
				{"kty": "RSA", "kid": f.kid.Load().(string), "use": "sig", "n": b64(key.N.Bytes()), "e": b64(e)},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *oidcFixture) authn(t *testing.T) *OIDC {
	t.Helper()
	o, err := NewOIDC(OIDCConfig{
		Issuer: f.srv.URL, Audience: "roaming-ui", RoleClaim: "groups",
		RoleMap: map[string]Role{"ro": Viewer, "ops": Operator, "root": Admin},
		Now:     f.now, MinRefreshInterval: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func (f *oidcFixture) token(t *testing.T, kid, alg string, claims map[string]any) string {
	t.Helper()
	base := map[string]any{"iss": f.srv.URL, "sub": "user-1", "aud": "roaming-ui", "exp": f.clock.Load() + 600, "groups": []string{"ops"}}
	for k, v := range claims {
		if v == nil {
			delete(base, k)
		} else {
			base[k] = v
		}
	}
	hb, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	cb, _ := json.Marshal(base)
	signed := b64(hb) + "." + b64(cb)
	var sig []byte
	if alg == "RS256" {
		sum := sha256.Sum256([]byte(signed))
		sig, _ = rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	}
	return signed + "." + b64(sig)
}

func bearer(tok string) *http.Request {
	return req("GET", "192.0.2.1:1", map[string]string{"Authorization": "Bearer " + tok})
}

func TestOIDCValidation(t *testing.T) {
	f := newFixture(t)
	o := f.authn(t)

	p, err := o.Authenticate(bearer(f.token(t, "k1", "RS256", nil)))
	if err != nil || p.Subject != "user-1" || p.Role != Operator || p.Method != "oidc" {
		t.Fatalf("valid token: %v %v", p, err)
	}
	p, err = o.Authenticate(bearer(f.token(t, "k1", "RS256", map[string]any{"groups": []string{"ro", "root"}, "aud": []string{"x", "roaming-ui"}})))
	if err != nil || p.Role != Admin {
		t.Fatalf("highest role/aud list: %v %v", p, err)
	}

	bad := map[string]map[string]any{
		"expired":  {"exp": f.clock.Load() - 3600},
		"no exp":   {"exp": nil},
		"future":   {"nbf": f.clock.Load() + 3600},
		"issuer":   {"iss": "https://other.example.test"},
		"audience": {"aud": "someone-else"},
	}
	for name, claims := range bad {
		if _, err := o.Authenticate(bearer(f.token(t, "k1", "RS256", claims))); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := o.Authenticate(bearer(f.token(t, "k1", "RS256", map[string]any{"groups": []string{"unmapped"}}))); !errors.Is(err, ErrForbidden) {
		t.Errorf("unmapped role: %v", err)
	}
	for _, alg := range []string{"none", "HS256"} {
		if _, err := o.Authenticate(bearer(f.token(t, "k1", alg, nil))); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("alg %s accepted: %v", alg, err)
		}
	}
	// Tampered payload.
	tok := f.token(t, "k1", "RS256", nil)
	forged := f.token(t, "k1", "RS256", map[string]any{"groups": []string{"root"}})
	mixed := tok[:len(tok)-len(tok)/3] + forged[len(forged)-len(forged)/3:]
	if _, err := o.Authenticate(bearer(mixed)); err == nil {
		t.Error("tampered token accepted")
	}
	// Not a JWT / no header: other authenticators may handle it.
	if _, err := o.Authenticate(bearer("opaque")); !errors.Is(err, ErrNoCredentials) {
		t.Errorf("opaque: %v", err)
	}
}

func TestOIDCJWKSRefresh(t *testing.T) {
	f := newFixture(t)
	o := f.authn(t)
	if _, err := o.Authenticate(bearer(f.token(t, "k1", "RS256", nil))); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Authenticate(bearer(f.token(t, "k1", "RS256", nil))); err != nil || f.hits.Load() != 1 {
		t.Fatalf("expected cached keys, hits=%d err=%v", f.hits.Load(), err)
	}

	// Key rotation: provider now serves k2; unknown kid triggers a refresh
	// once the rate-limit window has passed.
	f.kid.Store("k2")
	if _, err := o.Authenticate(bearer(f.token(t, "k2", "RS256", nil))); err == nil {
		t.Fatal("refresh must be rate limited")
	}
	f.clock.Add(5)
	if _, err := o.Authenticate(bearer(f.token(t, "k2", "RS256", nil))); err != nil {
		t.Fatalf("rotated key rejected: %v", err)
	}
	if f.hits.Load() != 2 {
		t.Fatalf("hits=%d", f.hits.Load())
	}

	// Expired cache refreshes periodically.
	f.clock.Add(int64(2 * time.Hour / time.Second))
	if _, err := o.Authenticate(bearer(f.token(t, "k2", "RS256", nil))); err != nil || f.hits.Load() != 3 {
		t.Fatalf("periodic refresh: hits=%d err=%v", f.hits.Load(), err)
	}

	// Provider outage keeps last-known-good keys.
	f.srv.Close()
	f.clock.Add(int64(2 * time.Hour / time.Second))
	if _, err := o.Authenticate(bearer(f.token(t, "k2", "RS256", nil))); err != nil {
		t.Fatalf("outage should use cached keys: %v", err)
	}
}

func TestOIDCES256(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
			{"kty": "EC", "crv": "P-256", "kid": "e1", "x": b64(key.X.FillBytes(make([]byte, 32))), "y": b64(key.Y.FillBytes(make([]byte, 32)))},
		}})
	}))
	defer srv.Close()
	o, err := NewOIDC(OIDCConfig{Issuer: "http://127.0.0.1:1", Audience: "a", JWKSURL: srv.URL, RoleMap: map[string]Role{"ops": Operator}, Now: func() time.Time { return time.Unix(1000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	hb, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "e1"})
	cb, _ := json.Marshal(map[string]any{"iss": "http://127.0.0.1:1", "sub": "s", "aud": "a", "exp": 2000, "roles": "ops"})
	signed := b64(hb) + "." + b64(cb)
	sum := sha256.Sum256([]byte(signed))
	r, s, _ := ecdsa.Sign(rand.Reader, key, sum[:])
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	p, err := o.Authenticate(bearer(signed + "." + b64(sig)))
	if err != nil || p.Role != Operator {
		t.Fatalf("es256: %v %v", p, err)
	}
}

func TestNewOIDCRejectsInsecureAndIncomplete(t *testing.T) {
	roles := map[string]Role{"a": Viewer}
	for name, cfg := range map[string]OIDCConfig{
		"no audience": {Issuer: "https://idp.example.test", RoleMap: roles},
		"no roles":    {Issuer: "https://idp.example.test", Audience: "a"},
		"http issuer": {Issuer: "http://idp.example.test", Audience: "a", RoleMap: roles},
		"http jwks":   {Issuer: "https://idp.example.test", Audience: "a", RoleMap: roles, JWKSURL: "http://idp.example.test/jwks"},
	} {
		if _, err := NewOIDC(cfg); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
