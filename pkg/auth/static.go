package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// MinTokenLength is the shortest accepted static API token.
const MinTokenLength = 16

// Token is a static API token credential. Subject is the audit identity.
type Token struct {
	Value   string
	Subject string
	Role    Role
}

// User is a basic-auth credential.
type User struct {
	Name     string
	Password string
	Role     Role
}

type tokenEntry struct {
	hash    [32]byte
	subject string
	role    Role
}

type userEntry struct {
	name, pass [32]byte
	subject    string
	role       Role
}

// Static authenticates "Authorization: Bearer <token>" and HTTP basic
// credentials against fixed lists. Secrets are compared in constant time.
type Static struct {
	tokens []tokenEntry
	users  []userEntry
}

// NewStatic validates and prepares static credentials.
func NewStatic(tokens []Token, users []User) (*Static, error) {
	s := &Static{}
	for i, t := range tokens {
		if len(t.Value) < MinTokenLength {
			return nil, fmt.Errorf("auth: token[%d] shorter than %d bytes", i, MinTokenLength)
		}
		if t.Subject == "" || t.Role == None {
			return nil, fmt.Errorf("auth: token[%d] needs subject and role", i)
		}
		s.tokens = append(s.tokens, tokenEntry{sha256.Sum256([]byte(t.Value)), t.Subject, t.Role})
	}
	for i, u := range users {
		if u.Name == "" || u.Password == "" || u.Role == None {
			return nil, fmt.Errorf("auth: user[%d] needs name, password and role", i)
		}
		s.users = append(s.users, userEntry{sha256.Sum256([]byte(u.Name)), sha256.Sum256([]byte(u.Password)), u.Name, u.Role})
	}
	if len(s.tokens)+len(s.users) == 0 {
		return nil, errors.New("auth: no static credentials configured")
	}
	return s, nil
}

// HasBasic reports whether basic-auth users are configured (used to choose
// the WWW-Authenticate challenge).
func (s *Static) HasBasic() bool { return len(s.users) > 0 }

// Authenticate implements Authenticator.
func (s *Static) Authenticate(r *http.Request) (*Principal, error) {
	h := r.Header.Get("Authorization")
	switch {
	case strings.HasPrefix(h, "Bearer "):
		sum := sha256.Sum256([]byte(strings.TrimSpace(h[len("Bearer "):])))
		var hit *tokenEntry
		for i := range s.tokens { // no early exit: constant work per request
			if subtle.ConstantTimeCompare(sum[:], s.tokens[i].hash[:]) == 1 {
				hit = &s.tokens[i]
			}
		}
		if hit == nil {
			// May be a JWT for a later authenticator in a Chain.
			return nil, ErrNoCredentials
		}
		return &Principal{Subject: hit.subject, Role: hit.role, Method: "token"}, nil
	case strings.HasPrefix(h, "Basic "):
		name, pass, ok := r.BasicAuth()
		if !ok {
			return nil, ErrUnauthenticated
		}
		ns, ps := sha256.Sum256([]byte(name)), sha256.Sum256([]byte(pass))
		var hit *userEntry
		for i := range s.users {
			u := &s.users[i]
			if subtle.ConstantTimeCompare(ns[:], u.name[:])&subtle.ConstantTimeCompare(ps[:], u.pass[:]) == 1 {
				hit = u
			}
		}
		if hit == nil {
			return nil, ErrUnauthenticated
		}
		return &Principal{Subject: hit.subject, Role: hit.role, Method: "basic"}, nil
	}
	return nil, ErrNoCredentials
}
