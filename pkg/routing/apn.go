package routing

import (
	"errors"
	"strings"
)

// ErrInvalidAPN is returned for malformed APN patterns.
var ErrInvalidAPN = errors.New("routing: invalid APN pattern")

// APNMatcher resolves APNs by exact match, then the longest "*.suffix"
// wildcard, then a bare "*" catch-all. Matching is case-insensitive.
type APNMatcher struct {
	exact    map[string]Route
	suffix   map[string]Route // key: ".suffix" (leading dot, lower-case)
	catchAll *Route
}

// NewAPNMatcher returns an empty matcher.
func NewAPNMatcher() *APNMatcher {
	return &APNMatcher{exact: map[string]Route{}, suffix: map[string]Route{}}
}

func normAPN(s string) string {
	return strings.TrimSuffix(strings.ToLower(s), ".")
}

// Insert adds r; Match is "name", "*.suffix" or "*".
func (m *APNMatcher) Insert(r Route) error {
	p := normAPN(r.Match)
	if p == "" || strings.ContainsAny(p, " \t") {
		return ErrInvalidAPN
	}
	r.Match = p
	put := func(mp map[string]Route, key string) {
		if old, ok := mp[key]; !ok || better(r, old) {
			mp[key] = r
		}
	}
	switch {
	case p == "*":
		if m.catchAll == nil || better(r, *m.catchAll) {
			m.catchAll = &r
		}
	case strings.HasPrefix(p, "*."):
		suf := p[1:]
		if len(suf) < 2 || strings.Contains(suf, "*") {
			return ErrInvalidAPN
		}
		put(m.suffix, suf)
	case strings.Contains(p, "*"):
		return ErrInvalidAPN
	default:
		put(m.exact, p)
	}
	return nil
}

// candidates calls fn from most to least specific; fn returns false to stop.
func (m *APNMatcher) candidates(apn string, fn func(Route) bool) {
	a := normAPN(apn)
	if a == "" {
		return
	}
	if r, ok := m.exact[a]; ok && !fn(r) {
		return
	}
	for i := 0; i < len(a); i++ {
		if a[i] != '.' || i == 0 {
			continue
		}
		if r, ok := m.suffix[a[i:]]; ok && !fn(r) {
			return
		}
	}
	if m.catchAll != nil {
		fn(*m.catchAll)
	}
}

// Lookup returns the most specific route for apn.
func (m *APNMatcher) Lookup(apn string) (Route, bool) {
	var out Route
	var found bool
	m.candidates(apn, func(r Route) bool { out, found = r, true; return false })
	return out, found
}

// Explain records every matching pattern, least specific first.
func (m *APNMatcher) Explain(apn string) Trace {
	tr := Trace{Input: apn}
	var rev []Step
	m.candidates(apn, func(r Route) bool { rev = append(rev, Step{Route: r}); return true })
	for i := len(rev) - 1; i >= 0; i-- {
		tr.Candidates = append(tr.Candidates, rev[i])
	}
	finish(&tr, "exact > longest wildcard suffix > catch-all")
	return tr
}
