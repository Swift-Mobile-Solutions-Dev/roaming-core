// Package routing implements longest-prefix matchers for IMSI prefixes,
// E.164/E.214 global titles and APN patterns, with deterministic tie-breaking
// and a dry-run explanation trace.
//
// Matchers are not safe for concurrent mutation. Build one, then publish it
// (for example via atomic.Pointer) and treat it as read-only.
package routing

import (
	"errors"
	"strings"
)

// Route is one routing entry.
type Route struct {
	Match    string // digit prefix (IMSI/GT) or APN pattern
	Target   string // peer name
	Priority int    // higher wins when Match is identical
	Name     string // final deterministic tie-breaker (lexicographic)
}

// better reports whether a should replace b for an identical Match.
func better(a, b Route) bool {
	if a.Priority != b.Priority {
		return a.Priority > b.Priority
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.Target < b.Target
}

// Step is one candidate considered during a lookup.
type Step struct {
	Route    Route
	Selected bool
}

// Trace is the dry-run explanation of a lookup.
type Trace struct {
	Input      string
	Candidates []Step // from least to most specific
	Matched    *Route // nil when no route matches
	Reason     string
}

// ErrInvalidDigits is returned for non-digit prefixes.
var ErrInvalidDigits = errors.New("routing: prefix must contain only digits (optional leading +)")

type node struct {
	child [10]*node
	route *Route
}

// DigitTrie matches the longest digit prefix (IMSI, E.164, E.214).
type DigitTrie struct {
	root node
	n    int
}

// NewDigitTrie returns an empty trie.
func NewDigitTrie() *DigitTrie { return &DigitTrie{} }

// Len returns the number of distinct prefixes.
func (t *DigitTrie) Len() int { return t.n }

func normDigits(s string) (string, bool) {
	s = strings.TrimPrefix(s, "+")
	if s == "" {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", false
		}
	}
	return s, true
}

// Insert adds r. For an identical prefix the better route (priority, then
// name) is kept, independent of insertion order.
func (t *DigitTrie) Insert(r Route) error {
	d, ok := normDigits(r.Match)
	if !ok {
		return ErrInvalidDigits
	}
	r.Match = d
	cur := &t.root
	for i := 0; i < len(d); i++ {
		c := d[i] - '0'
		if cur.child[c] == nil {
			cur.child[c] = &node{}
		}
		cur = cur.child[c]
	}
	if cur.route == nil {
		t.n++
		cur.route = &r
	} else if better(r, *cur.route) {
		cur.route = &r
	}
	return nil
}

// Lookup returns the longest-prefix route for key. It does not allocate.
func (t *DigitTrie) Lookup(key string) (Route, bool) {
	d, ok := normDigits(key)
	if !ok {
		return Route{}, false
	}
	var best *Route
	cur := &t.root
	for i := 0; i < len(d); i++ {
		cur = cur.child[d[i]-'0']
		if cur == nil {
			break
		}
		if cur.route != nil {
			best = cur.route
		}
	}
	if best == nil {
		return Route{}, false
	}
	return *best, true
}

// Explain performs Lookup and records every matching prefix.
func (t *DigitTrie) Explain(key string) Trace {
	tr := Trace{Input: key}
	d, ok := normDigits(key)
	if !ok {
		tr.Reason = "invalid key: digits required"
		return tr
	}
	cur := &t.root
	for i := 0; i < len(d); i++ {
		cur = cur.child[d[i]-'0']
		if cur == nil {
			break
		}
		if cur.route != nil {
			tr.Candidates = append(tr.Candidates, Step{Route: *cur.route})
		}
	}
	finish(&tr, "longest prefix")
	return tr
}

func finish(tr *Trace, rule string) {
	if len(tr.Candidates) == 0 {
		tr.Reason = "no matching route"
		return
	}
	last := len(tr.Candidates) - 1
	tr.Candidates[last].Selected = true
	m := tr.Candidates[last].Route
	tr.Matched = &m
	tr.Reason = "selected by " + rule
}
