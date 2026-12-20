package allowlist

import (
	"net/netip"
	"testing"
)

func TestFailClosed(t *testing.T) {
	var nilList *List
	empty, err := New(Spec{})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []*List{nilList, empty} {
		if l.AllowAddr(netip.MustParseAddr("192.0.2.1")) || l.AllowPointCode(1) ||
			l.AllowRealm("example.org") || l.AllowIMSI("001010000000001") {
			t.Fatal("empty/nil allowlist must deny")
		}
	}
}

func TestAllow(t *testing.T) {
	l, err := New(Spec{
		CIDRs:        []string{"192.0.2.0/24", "198.51.100.7", "2001:db8::/32"},
		PointCodes:   []uint32{1001},
		Realms:       []string{"EPC.Example.org."},
		IMSIPrefixes: []string{"00101", "99999"},
	})
	if err != nil {
		t.Fatal(err)
	}
	yes := []string{"192.0.2.200", "198.51.100.7", "2001:db8::1", "::ffff:192.0.2.5"}
	no := []string{"192.0.3.1", "198.51.100.8", "203.0.113.1", "2001:db9::1"}
	for _, s := range yes {
		if !l.AllowAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
	for _, s := range no {
		if l.AllowAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s should be denied", s)
		}
	}
	if l.AllowAddr(netip.Addr{}) {
		t.Error("invalid addr must be denied")
	}
	if !l.AllowPointCode(1001) || l.AllowPointCode(1002) {
		t.Error("point code")
	}
	if !l.AllowRealm("epc.example.org") || !l.AllowRealm("EPC.EXAMPLE.ORG.") || l.AllowRealm("other.org") || l.AllowRealm("") {
		t.Error("realm")
	}
	if !l.AllowIMSI("001010000000001") || !l.AllowIMSI("999990000000001") || l.AllowIMSI("310150123456789") || l.AllowIMSI("0010") || l.AllowIMSI("00101x") {
		t.Error("imsi")
	}
}

func TestNewErrors(t *testing.T) {
	for _, s := range []Spec{
		{CIDRs: []string{"nope"}},
		{IMSIPrefixes: []string{"12a"}},
		{IMSIPrefixes: []string{""}},
		{Realms: []string{""}},
	} {
		if _, err := New(s); err == nil {
			t.Errorf("expected error for %+v", s)
		}
	}
}

func TestZeroAlloc(t *testing.T) {
	l, _ := New(Spec{CIDRs: []string{"192.0.2.0/24"}, Realms: []string{"a.example.org"}, IMSIPrefixes: []string{"00101"}, PointCodes: []uint32{1}})
	a := netip.MustParseAddr("192.0.2.9")
	n := testing.AllocsPerRun(100, func() {
		l.AllowAddr(a)
		l.AllowRealm("a.example.org")
		l.AllowIMSI("001010000000001")
		l.AllowPointCode(1)
	})
	if n != 0 {
		t.Fatalf("allocs = %v, want 0", n)
	}
}

func FuzzAllow(f *testing.F) {
	f.Add("192.0.2.0/24", "192.0.2.1", "001010000000001", "a.org")
	f.Fuzz(func(t *testing.T, cidr, addr, imsi, realm string) {
		l, err := New(Spec{CIDRs: []string{cidr}, IMSIPrefixes: []string{imsi}, Realms: []string{realm}})
		if err != nil {
			return
		}
		if a, err := netip.ParseAddr(addr); err == nil {
			l.AllowAddr(a)
		}
		l.AllowIMSI(imsi)
		l.AllowRealm(realm)
	})
}
