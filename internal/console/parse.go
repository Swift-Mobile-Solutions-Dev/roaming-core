package console

import (
	"fmt"
	"strings"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
)

// ParseDaemons parses "name=url" entries, for example
// "gtp-proxy=http://192.0.2.10:9100". token is applied to every daemon.
func ParseDaemons(entries []string, token string) ([]Daemon, error) {
	var out []Daemon
	for _, e := range entries {
		name, u, ok := strings.Cut(e, "=")
		if !ok || name == "" || u == "" {
			return nil, fmt.Errorf("console: daemon %q: want name=url", name)
		}
		out = append(out, Daemon{Name: strings.TrimSpace(name), AdminURL: strings.TrimSpace(u), Token: token})
	}
	return out, nil
}

// ParsePullTokens parses a comma-separated list of "service=token" (valid for
// one service) or bare "token" (valid for every service) entries.
func ParsePullTokens(s string) ([]PullToken, error) {
	var out []PullToken
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if svc, val, ok := strings.Cut(part, "="); ok {
			out = append(out, PullToken{Service: strings.TrimSpace(svc), Value: val})
		} else {
			out = append(out, PullToken{Value: part})
		}
	}
	return out, nil
}

// ParseRoleMap parses "claimValue=role" pairs (comma-separated) for OIDC.
func ParseRoleMap(s string) (map[string]auth.Role, error) {
	m := map[string]auth.Role{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("console: role map entry %q: want value=role", part)
		}
		r, err := auth.ParseRole(v)
		if err != nil {
			return nil, err
		}
		m[strings.TrimSpace(k)] = r
	}
	return m, nil
}
