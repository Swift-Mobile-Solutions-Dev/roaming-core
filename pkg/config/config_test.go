package config

import (
	"os"
	"strings"
	"testing"
)

func TestExampleConfigValid(t *testing.T) {
	raw, err := os.ReadFile("../../examples/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestParseStrict(t *testing.T) {
	if _, err := Parse([]byte("bogus: 1\n")); err == nil {
		t.Error("unknown field must fail")
	}
	if _, err := Parse([]byte("peers: [")); err == nil {
		t.Error("malformed yaml must fail")
	}
	if _, err := Parse(nil); err == nil {
		t.Error("empty document must fail (guards against truncated writes)")
	}
	if c, err := Parse([]byte("peers: []\n")); err != nil || c.Validate() != nil {
		t.Error("explicit empty config is valid")
	}
}

func TestValidate(t *testing.T) {
	base := "peers:\n  - {name: a, address: 192.0.2.1}\n"
	bad := map[string]string{
		"dup peer":         base + "  - {name: a, address: 192.0.2.2}\n",
		"no addr":          "peers:\n  - {name: a}\n",
		"unknown peer":     base + "routes:\n  imsi:\n    - {match: '00101', peer: zz}\n",
		"non-digit":        base + "routes:\n  imsi:\n    - {match: '0x1', peer: a}\n",
		"bad cidr":         base + "allowlist:\n  cidrs: [nope]\n",
		"apn mid wildcard": base + "routes:\n  apn:\n    - {match: 'a*b', peer: a}\n",
		"apn suffix wc":    base + "routes:\n  apn:\n    - {match: '*.a*', peer: a}\n",
		"v4-mapped cidr":   base + "allowlist:\n  cidrs: ['::ffff:192.0.2.0/120']\n",
		"bad peer addr":    "peers:\n  - {name: a, address: 'host:'}\n",
		"plus imsi route":  base + "routes:\n  imsi:\n    - {match: '+00101', peer: a}\n",
		"bad imsi pfx":     base + "allowlist:\n  imsi_prefixes: ['1a']\n",
	}
	for name, y := range bad {
		c, err := Parse([]byte(y))
		if err != nil {
			t.Errorf("%s: parse: %v", name, err)
			continue
		}
		if c.Validate() == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
	if (*Config)(nil).Validate() == nil {
		t.Error("nil must fail")
	}
}

func TestStoreLastKnownGood(t *testing.T) {
	s := NewStore[*Config]()
	if s.Load() != nil {
		t.Fatal("empty store must return nil")
	}
	good, _ := Parse([]byte("peers:\n  - {name: a, address: 192.0.2.1}\n"))
	snap, err := s.Update(good, []byte("v1"))
	if err != nil || snap.Version != 1 || len(snap.Hash) != 64 {
		t.Fatalf("update: %v %+v", err, snap)
	}
	invalid, _ := Parse([]byte("peers:\n  - {name: ''}\n"))
	if _, err := s.Update(invalid, []byte("v2")); err == nil || !strings.Contains(err.Error(), "invalid snapshot") {
		t.Fatalf("expected rejection, got %v", err)
	}
	if s.Load() != snap || s.Errors() != 1 || s.LastError() == nil {
		t.Fatal("last-known-good must be retained")
	}
	snap2, _ := s.Update(good, []byte("v3"))
	if snap2.Version != 2 || snap2.Hash == snap.Hash {
		t.Fatalf("version/hash: %+v", snap2)
	}
}

func FuzzParseConfig(f *testing.F) {
	raw, _ := os.ReadFile("../../examples/config.yaml")
	f.Add(raw)
	f.Add([]byte("peers: [\n"))
	f.Add([]byte("allowlist: {cidrs: [192.0.2.0/24]}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err != nil {
			return
		}
		_ = c.Validate()
	})
}
