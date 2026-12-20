package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// CSRF cookie and header names (double-submit pattern).
const (
	CSRFCookie = "rc_csrf"
	CSRFHeader = "X-CSRF-Token"
)

// Guard authenticates requests and enforces a minimum role.
type Guard struct {
	Authn Authenticator
	// Challenge is the WWW-Authenticate value sent with 401 responses
	// (default `Bearer realm="roaming-core"`).
	Challenge string
	// OnDeny, if set, is called for every rejected request (p may be nil).
	OnDeny func(r *http.Request, p *Principal, status int)
}

// Require returns a handler that responds 401 for unauthenticated callers,
// 403 when the caller's role is below min, and otherwise calls next with the
// principal stored in the request context.
func (g *Guard) Require(min Role, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := g.Authn.Authenticate(r)
		switch {
		case errors.Is(err, ErrForbidden):
			g.deny(w, r, nil, http.StatusForbidden)
		case err != nil || p == nil:
			g.deny(w, r, nil, http.StatusUnauthorized)
		case !p.Role.Allows(min):
			g.deny(w, r, p, http.StatusForbidden)
		default:
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
		}
	})
}

func (g *Guard) deny(w http.ResponseWriter, r *http.Request, p *Principal, status int) {
	if g.OnDeny != nil {
		g.OnDeny(r, p, status)
	}
	if status == http.StatusUnauthorized {
		ch := g.Challenge
		if ch == "" {
			ch = `Bearer realm="roaming-core"`
		}
		w.Header().Set("WWW-Authenticate", ch)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	msg := `{"error":"unauthorized"}`
	if status == http.StatusForbidden {
		msg = `{"error":"forbidden"}`
	}
	_, _ = w.Write([]byte(msg + "\n"))
}

// SecurityHeaders sets restrictive defaults for an API + static UI that uses
// only same-origin scripts and styles.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// CSRF protects browser writes. Safe methods receive a CSRF cookie; unsafe
// methods must echo it in the X-CSRF-Token header, and cross-site Origin /
// Sec-Fetch-Site values are rejected. Requests carrying an explicit
// "Authorization: Bearer" header are exempt because browsers never attach
// that header ambiently.
func CSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			if _, err := r.Cookie(CSRFCookie); err != nil {
				setCSRFCookie(w, r)
			}
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			next.ServeHTTP(w, r)
			return
		}
		if !sameOrigin(r) || !validCSRFToken(r) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("{\"error\":\"csrf check failed\"}\n"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func setCSRFCookie(w http.ResponseWriter, r *http.Request) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookie,
		Value:    hex.EncodeToString(b),
		Path:     "/",
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
		// Not HttpOnly: the UI script must read it to echo in the header.
	})
}

func validCSRFToken(r *http.Request) bool {
	c, err := r.Cookie(CSRFCookie)
	if err != nil || c.Value == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.Header.Get(CSRFHeader))) == 1
}

func sameOrigin(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	return err == nil && u.Host == r.Host
}
