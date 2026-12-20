// Package auth provides pluggable HTTP authentication (disabled, static
// token / basic auth, OIDC JWT) and role-based access control for the
// embeddable admin UI.
package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
)

// Role is an access level. Higher roles include all lower ones.
type Role int

// Roles in ascending order of privilege. None is the zero value (no access).
const (
	None Role = iota
	// Viewer may read state and use the dry-run simulator.
	Viewer
	// Operator may additionally stage, edit, apply and reload configuration.
	Operator
	// Admin may additionally read the audit log and has full write access.
	Admin
)

func (r Role) String() string {
	switch r {
	case Viewer:
		return "viewer"
	case Operator:
		return "operator"
	case Admin:
		return "admin"
	default:
		return "none"
	}
}

// ParseRole converts "viewer", "operator" or "admin" into a Role.
func ParseRole(s string) (Role, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "viewer":
		return Viewer, nil
	case "operator":
		return Operator, nil
	case "admin":
		return Admin, nil
	}
	return None, fmt.Errorf("auth: unknown role %q", s)
}

// Allows reports whether r grants at least the minimum role.
func (r Role) Allows(min Role) bool { return r != None && r >= min }

// Principal is an authenticated caller. Subject is a non-secret identifier
// safe to write to audit logs.
type Principal struct {
	Subject string
	Role    Role
	Method  string // "disabled", "token", "basic" or "oidc"
}

// Authentication errors.
var (
	// ErrNoCredentials means the authenticator found nothing it handles, so
	// the next authenticator in a Chain may try.
	ErrNoCredentials = errors.New("auth: no credentials")
	// ErrUnauthenticated means credentials were present but invalid.
	ErrUnauthenticated = errors.New("auth: invalid credentials")
	// ErrForbidden means the caller is valid but has no usable role.
	ErrForbidden = errors.New("auth: no role granted")
)

// Authenticator identifies the caller of an HTTP request.
type Authenticator interface {
	Authenticate(r *http.Request) (*Principal, error)
}

// Chain tries each authenticator in order. The first success wins; the first
// error other than ErrNoCredentials is returned if none succeed.
func Chain(as ...Authenticator) Authenticator { return chain(as) }

type chain []Authenticator

func (c chain) Authenticate(r *http.Request) (*Principal, error) {
	var firstErr error
	for _, a := range c {
		p, err := a.Authenticate(r)
		if err == nil {
			return p, nil
		}
		if !errors.Is(err, ErrNoCredentials) && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, ErrNoCredentials
}

// Disabled performs no authentication and is intended for localhost/dev use.
// Unless AllowRemote is set it fails closed for non-loopback peers.
type Disabled struct {
	Role        Role // defaults to Admin
	AllowRemote bool
}

// Authenticate implements Authenticator.
func (d Disabled) Authenticate(r *http.Request) (*Principal, error) {
	if !d.AllowRemote && !isLoopback(r.RemoteAddr) {
		return nil, ErrUnauthenticated
	}
	role := d.Role
	if role == None {
		role = Admin
	}
	return &Principal{Subject: "anonymous", Role: role, Method: "disabled"}, nil
}

func isLoopback(remote string) bool {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return false
	}
	return ap.Addr().Unmap().IsLoopback()
}

type ctxKey struct{}

// WithPrincipal stores p in ctx.
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// FromContext returns the authenticated principal, if any.
func FromContext(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(*Principal)
	return p, ok && p != nil
}
