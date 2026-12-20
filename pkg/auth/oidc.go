package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// OIDCConfig configures JWT bearer validation against an OIDC provider.
type OIDCConfig struct {
	Issuer   string // required; compared with the "iss" claim
	Audience string // required; must appear in the "aud" claim
	// JWKSURL is optional; when empty it is discovered from
	// Issuer + "/.well-known/openid-configuration".
	JWKSURL string
	// RoleClaim names the claim (string or list of strings) carrying group /
	// role values. Defaults to "roles".
	RoleClaim string
	// RoleMap maps claim values to roles; at least one entry is required.
	// The highest mapped role wins.
	RoleMap map[string]Role

	RefreshInterval    time.Duration // JWKS cache lifetime (default 1h)
	MinRefreshInterval time.Duration // floor between fetches (default 30s)
	Leeway             time.Duration // clock skew tolerance (default 30s)
	HTTPClient         *http.Client  // default: 10s timeout
	Now                func() time.Time
}

// OIDC validates RS256 / ES256 JWTs, refreshing the issuer's JWKS on expiry
// and when an unknown key id is presented.
type OIDC struct {
	cfg  OIDCConfig
	keys atomic.Pointer[keySet]
	mu   sync.Mutex // serialises refreshes
	jwks string
}

type keySet struct {
	keys    map[string]crypto.PublicKey
	fetched time.Time
}

// NewOIDC validates cfg and returns an authenticator. No network I/O happens
// until the first token is presented.
func NewOIDC(cfg OIDCConfig) (*OIDC, error) {
	if cfg.Issuer == "" || cfg.Audience == "" {
		return nil, errors.New("auth: oidc issuer and audience are required")
	}
	if len(cfg.RoleMap) == 0 {
		return nil, errors.New("auth: oidc role map is required")
	}
	if cfg.RoleClaim == "" {
		cfg.RoleClaim = "roles"
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = time.Hour
	}
	if cfg.MinRefreshInterval <= 0 {
		cfg.MinRefreshInterval = 30 * time.Second
	}
	if cfg.Leeway <= 0 {
		cfg.Leeway = 30 * time.Second
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	o := &OIDC{cfg: cfg, jwks: cfg.JWKSURL}
	if o.jwks != "" {
		if err := checkFetchURL(o.jwks); err != nil {
			return nil, err
		}
	}
	return o, checkFetchURL(cfg.Issuer)
}

// checkFetchURL requires https, except for loopback hosts (tests, sidecars).
func checkFetchURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("auth: invalid oidc url")
	}
	if u.Scheme == "https" {
		return nil
	}
	if ap, err := netip.ParseAddr(u.Hostname()); u.Scheme == "http" && (u.Hostname() == "localhost" || err == nil && ap.IsLoopback()) {
		return nil
	}
	return errors.New("auth: oidc urls must use https")
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type jwtClaims struct {
	Iss string          `json:"iss"`
	Sub string          `json:"sub"`
	Aud json.RawMessage `json:"aud"`
	Exp *float64        `json:"exp"`
	Nbf *float64        `json:"nbf"`
}

// Authenticate implements Authenticator.
func (o *OIDC) Authenticate(r *http.Request) (*Principal, error) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return nil, ErrNoCredentials
	}
	tok := strings.TrimSpace(h[len("Bearer "):])
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, ErrNoCredentials // not a JWT; let other authenticators try
	}
	var hdr jwtHeader
	if err := decodeSegment(parts[0], &hdr); err != nil {
		return nil, ErrUnauthenticated
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" {
		return nil, ErrUnauthenticated
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrUnauthenticated
	}
	key, err := o.keyFor(r.Context(), hdr.Kid)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	if !verify(hdr.Alg, key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, ErrUnauthenticated
	}
	var c jwtClaims
	var raw map[string]json.RawMessage
	if decodeSegment(parts[1], &c) != nil || decodeSegment(parts[1], &raw) != nil {
		return nil, ErrUnauthenticated
	}
	if err := o.checkClaims(&c); err != nil {
		return nil, ErrUnauthenticated
	}
	role := o.role(raw[o.cfg.RoleClaim])
	if role == None || c.Sub == "" {
		return nil, ErrForbidden
	}
	return &Principal{Subject: c.Sub, Role: role, Method: "oidc"}, nil
}

func (o *OIDC) checkClaims(c *jwtClaims) error {
	now := o.cfg.Now()
	lw := o.cfg.Leeway
	if c.Iss != o.cfg.Issuer {
		return errors.New("issuer mismatch")
	}
	if c.Exp == nil || !now.Before(unix(*c.Exp).Add(lw)) {
		return errors.New("expired")
	}
	if c.Nbf != nil && now.Add(lw).Before(unix(*c.Nbf)) {
		return errors.New("not yet valid")
	}
	var one string
	var many []string
	if json.Unmarshal(c.Aud, &one) == nil {
		many = []string{one}
	} else if json.Unmarshal(c.Aud, &many) != nil {
		return errors.New("bad aud")
	}
	for _, a := range many {
		if a == o.cfg.Audience {
			return nil
		}
	}
	return errors.New("audience mismatch")
}

func unix(f float64) time.Time { return time.Unix(int64(f), 0) }

func (o *OIDC) role(raw json.RawMessage) Role {
	var vals []string
	var one string
	if json.Unmarshal(raw, &one) == nil {
		vals = strings.Fields(one)
	} else if json.Unmarshal(raw, &vals) != nil {
		return None
	}
	best := None
	for _, v := range vals {
		if r, ok := o.cfg.RoleMap[v]; ok && r > best {
			best = r
		}
	}
	return best
}

func decodeSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func verify(alg string, key crypto.PublicKey, signed, sig []byte) bool {
	sum := sha256.Sum256(signed)
	switch k := key.(type) {
	case *rsa.PublicKey:
		return alg == "RS256" && rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig) == nil
	case *ecdsa.PublicKey:
		if alg != "ES256" || len(sig) != 64 {
			return false
		}
		return ecdsa.Verify(k, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}

// keyFor returns the verification key for kid, refreshing the JWKS when the
// cache is stale or the kid is unknown (rate limited).
func (o *OIDC) keyFor(ctx context.Context, kid string) (crypto.PublicKey, error) {
	now := o.cfg.Now()
	ks := o.keys.Load()
	if ks != nil && now.Sub(ks.fetched) < o.cfg.RefreshInterval {
		if k, ok := pick(ks, kid); ok {
			return k, nil
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	ks = o.keys.Load()
	if ks != nil && now.Sub(ks.fetched) < o.cfg.MinRefreshInterval {
		k, ok := pick(ks, kid)
		if !ok {
			return nil, errors.New("unknown key id")
		}
		return k, nil
	}
	nks, err := o.fetch(ctx)
	if err != nil {
		// Keep serving last-known-good keys on refresh failure.
		if ks != nil {
			if k, ok := pick(ks, kid); ok {
				return k, nil
			}
		}
		return nil, err
	}
	o.keys.Store(nks)
	if k, ok := pick(nks, kid); ok {
		return k, nil
	}
	return nil, errors.New("unknown key id")
}

func pick(ks *keySet, kid string) (crypto.PublicKey, bool) {
	if kid == "" && len(ks.keys) == 1 {
		for _, k := range ks.keys {
			return k, true
		}
	}
	k, ok := ks.keys[kid]
	return k, ok
}

func (o *OIDC) getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := o.cfg.HTTPClient.Do(req)
	if err != nil {
		return errors.New("auth: oidc fetch failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("auth: oidc fetch status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

func (o *OIDC) fetch(ctx context.Context) (*keySet, error) {
	if o.jwks == "" {
		var d struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := o.getJSON(ctx, strings.TrimSuffix(o.cfg.Issuer, "/")+"/.well-known/openid-configuration", &d); err != nil {
			return nil, err
		}
		if d.Issuer != o.cfg.Issuer || checkFetchURL(d.JWKSURI) != nil {
			return nil, errors.New("auth: invalid oidc discovery document")
		}
		o.jwks = d.JWKSURI
	}
	var doc struct {
		Keys []struct {
			Kty, Kid, Use, Crv, N, E, X, Y string
		} `json:"keys"`
	}
	if err := o.getJSON(ctx, o.jwks, &doc); err != nil {
		return nil, err
	}
	ks := &keySet{keys: map[string]crypto.PublicKey{}, fetched: o.cfg.Now()}
	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "RSA":
			n, e := b64Int(k.N), b64Int(k.E)
			if n != nil && e != nil && e.IsInt64() && e.Int64() > 1 && n.BitLen() >= 2048 {
				ks.keys[k.Kid] = &rsa.PublicKey{N: n, E: int(e.Int64())}
			}
		case "EC":
			x, y := b64Int(k.X), b64Int(k.Y)
			if k.Crv == "P-256" && x != nil && y != nil && elliptic.P256().IsOnCurve(x, y) {
				ks.keys[k.Kid] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
			}
		}
	}
	if len(ks.keys) == 0 {
		return nil, errors.New("auth: jwks contains no usable keys")
	}
	return ks, nil
}

func b64Int(s string) *big.Int {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil
	}
	return new(big.Int).SetBytes(b)
}
