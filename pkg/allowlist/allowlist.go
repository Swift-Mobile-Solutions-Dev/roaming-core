// Package allowlist provides fail-closed, immutable allowlists for peer
// addresses, SS7 point codes, Diameter realms and IMSI prefixes. Lookups do
// not allocate. A nil or empty list denies everything.
package allowlist

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Spec is the input used to build a List.
type Spec struct {
	CIDRs        []string // CIDR prefixes or single addresses
	PointCodes   []uint32
	Realms       []string
	IMSIPrefixes []string
}

// List is immutable after New and safe for concurrent use.
type List struct {
	cidrs    map[netip.Prefix]struct{}
	v4Bits   []int // distinct prefix lengths present, descending
	v6Bits   []int
	pcs      map[uint32]struct{}
	realms   map[string]struct{}
	imsi     map[string]struct{}
	imsiLens []int
}

// New builds a List, rejecting malformed entries.
func New(s Spec) (*List, error) {
	l := &List{
		cidrs:  map[netip.Prefix]struct{}{},
		pcs:    map[uint32]struct{}{},
		realms: map[string]struct{}{},
		imsi:   map[string]struct{}{},
	}
	v4, v6, il := map[int]struct{}{}, map[int]struct{}{}, map[int]struct{}{}
	for _, c := range s.CIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			a, err2 := netip.ParseAddr(c)
			if err2 != nil {
				return nil, fmt.Errorf("allowlist: invalid CIDR %q", c)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("allowlist: IPv4-mapped prefix %q not supported", c)
		}
		p = p.Masked()
		l.cidrs[p] = struct{}{}
		if p.Addr().Is4() {
			v4[p.Bits()] = struct{}{}
		} else {
			v6[p.Bits()] = struct{}{}
		}
	}
	l.v4Bits, l.v6Bits = keys(v4), keys(v6)
	for _, pc := range s.PointCodes {
		l.pcs[pc] = struct{}{}
	}
	for _, r := range s.Realms {
		r = strings.ToLower(strings.TrimSuffix(r, "."))
		if r == "" {
			return nil, fmt.Errorf("allowlist: empty realm")
		}
		l.realms[r] = struct{}{}
	}
	for _, p := range s.IMSIPrefixes {
		if !digits(p) {
			return nil, fmt.Errorf("allowlist: invalid IMSI prefix %q", p)
		}
		l.imsi[p] = struct{}{}
		il[len(p)] = struct{}{}
	}
	l.imsiLens = keys(il)
	return l, nil
}

func keys(m map[int]struct{}) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(out)))
	return out
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// AllowAddr reports whether addr falls inside an allowed prefix.
func (l *List) AllowAddr(addr netip.Addr) bool {
	if l == nil || len(l.cidrs) == 0 || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	bits := l.v6Bits
	if addr.Is4() {
		bits = l.v4Bits
	}
	for _, b := range bits {
		p, err := addr.Prefix(b)
		if err != nil {
			continue
		}
		if _, ok := l.cidrs[p]; ok {
			return true
		}
	}
	return false
}

// AllowPointCode reports whether pc is allowed.
func (l *List) AllowPointCode(pc uint32) bool {
	if l == nil {
		return false
	}
	_, ok := l.pcs[pc]
	return ok
}

// AllowRealm reports whether the Diameter realm is allowed (case-insensitive).
func (l *List) AllowRealm(realm string) bool {
	if l == nil || len(l.realms) == 0 {
		return false
	}
	realm = strings.TrimSuffix(realm, ".")
	if realm == "" {
		return false
	}
	// ToLower returns its argument unchanged (no allocation) if already lower.
	_, ok := l.realms[strings.ToLower(realm)]
	return ok
}

// AllowIMSI reports whether imsi starts with an allowed prefix.
func (l *List) AllowIMSI(imsi string) bool {
	if l == nil || len(l.imsi) == 0 || !digits(imsi) {
		return false
	}
	for _, n := range l.imsiLens {
		if n > len(imsi) {
			continue
		}
		if _, ok := l.imsi[imsi[:n]]; ok {
			return true
		}
	}
	return false
}
