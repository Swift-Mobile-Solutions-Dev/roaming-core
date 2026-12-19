package routing

import "testing"

func TestDigitTrieLongestPrefix(t *testing.T) {
	tr := NewDigitTrie()
	for _, r := range []Route{
		{Match: "00101", Target: "a", Name: "plmn"},
		{Match: "001010123", Target: "b", Name: "range"},
		{Match: "+1555", Target: "c", Name: "gt"},
	} {
		if err := tr.Insert(r); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		key, want string
		ok        bool
	}{
		{"001010123456789", "b", true},
		{"001019999999999", "a", true},
		{"15551234567", "c", true},
		{"+15551234567", "c", true},
		{"99999123", "", false},
		{"abc", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		r, ok := tr.Lookup(c.key)
		if ok != c.ok || r.Target != c.want {
			t.Errorf("Lookup(%q) = %v,%v want %q,%v", c.key, r.Target, ok, c.want, c.ok)
		}
	}
	if err := tr.Insert(Route{Match: "12x"}); err == nil {
		t.Error("expected error for non-digit prefix")
	}
}

func TestDigitTrieTieBreak(t *testing.T) {
	routes := []Route{
		{Match: "00101", Target: "x", Priority: 1, Name: "b"},
		{Match: "00101", Target: "y", Priority: 5, Name: "z"},
		{Match: "00101", Target: "w", Priority: 5, Name: "a"},
	}
	for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}, {1, 0, 2}} {
		tr := NewDigitTrie()
		for _, i := range order {
			_ = tr.Insert(routes[i])
		}
		r, _ := tr.Lookup("001010000000000")
		if r.Target != "w" {
			t.Fatalf("order %v: got %q want w", order, r.Target)
		}
	}
}

func TestDigitTrieExplain(t *testing.T) {
	tr := NewDigitTrie()
	_ = tr.Insert(Route{Match: "001", Target: "a"})
	_ = tr.Insert(Route{Match: "00101", Target: "b"})
	x := tr.Explain("001010")
	if x.Matched == nil || x.Matched.Target != "b" || len(x.Candidates) != 2 || !x.Candidates[1].Selected {
		t.Fatalf("bad trace: %+v", x)
	}
	if x := tr.Explain("9"); x.Matched != nil || x.Reason == "" {
		t.Fatalf("expected no match: %+v", x)
	}
}

func TestAPN(t *testing.T) {
	m := NewAPNMatcher()
	for _, r := range []Route{
		{Match: "internet", Target: "exact"},
		{Match: "*.gprs", Target: "short"},
		{Match: "*.mnc001.mcc001.gprs", Target: "long"},
		{Match: "*", Target: "any"},
	} {
		if err := m.Insert(r); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]string{
		"internet":                  "exact",
		"INTERNET.":                 "exact",
		"ims.mnc001.mcc001.gprs":    "long",
		"ims.mnc002.mcc001.gprs":    "short",
		"mnc001.mcc001.gprs":        "short", // "*." needs a label before the suffix
		"other":                     "any",
		"a.b.mnc001.mcc001.gprs":    "long",
		".mnc001.mcc001.gprs":       "short",
		"x.mnc001.mcc001.gprs.evil": "any",
	}
	for in, want := range cases {
		r, ok := m.Lookup(in)
		if !ok || r.Target != want {
			t.Errorf("Lookup(%q) = %q,%v want %q", in, r.Target, ok, want)
		}
	}
	tr := m.Explain("ims.mnc001.mcc001.gprs")
	if tr.Matched == nil || tr.Matched.Target != "long" || len(tr.Candidates) != 3 {
		t.Fatalf("bad trace: %+v", tr)
	}
	for _, bad := range []string{"", "a*b", "*.a*"} {
		if err := NewAPNMatcher().Insert(Route{Match: bad}); err == nil {
			t.Errorf("Insert(%q) should fail", bad)
		}
	}
	if _, ok := NewAPNMatcher().Lookup("x"); ok {
		t.Error("empty matcher must not match")
	}
}

func FuzzRouting(f *testing.F) {
	f.Add("00101", "001010123", "*.a.b", "x.a.b")
	f.Fuzz(func(t *testing.T, prefix, key, pat, apn string) {
		tr := NewDigitTrie()
		if tr.Insert(Route{Match: prefix, Target: "t"}) == nil {
			if r, ok := tr.Lookup(prefix); !ok || r.Target != "t" {
				t.Fatalf("inserted prefix %q not found", prefix)
			}
		}
		_, _ = tr.Lookup(key)
		_ = tr.Explain(key)
		m := NewAPNMatcher()
		_ = m.Insert(Route{Match: pat, Target: "t"})
		_, _ = m.Lookup(apn)
		_ = m.Explain(apn)
	})
}

func FuzzInsert(f *testing.F) {
	f.Add("+123", "123456")
	f.Fuzz(func(t *testing.T, a, key string) {
		tr := NewDigitTrie()
		_ = tr.Insert(Route{Match: a})
		r1, ok1 := tr.Lookup(key)
		x := tr.Explain(key)
		if ok1 != (x.Matched != nil) || (ok1 && r1 != *x.Matched) {
			t.Fatalf("Lookup/Explain disagree for %q", key)
		}
	})
}
