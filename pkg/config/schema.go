package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the shared control-plane configuration schema.
type Config struct {
	Peers     []Peer          `yaml:"peers"`
	Routes    Routes          `yaml:"routes"`
	Allowlist AllowlistConfig `yaml:"allowlist"`
}

// Peer describes a remote endpoint.
type Peer struct {
	Name    string `yaml:"name"`
	Address string `yaml:"address"`
	Realm   string `yaml:"realm,omitempty"`
}

// Route maps a prefix/pattern to a peer.
type Route struct {
	Match    string `yaml:"match"`
	Peer     string `yaml:"peer"`
	Priority int    `yaml:"priority,omitempty"`
	Name     string `yaml:"name,omitempty"`
}

// Routes groups routing tables by key type.
type Routes struct {
	IMSI []Route `yaml:"imsi"`
	GT   []Route `yaml:"gt"`
	APN  []Route `yaml:"apn"`
}

// AllowlistConfig lists permitted sources. Empty lists deny everything.
type AllowlistConfig struct {
	CIDRs        []string `yaml:"cidrs"`
	PointCodes   []uint32 `yaml:"point_codes"`
	Realms       []string `yaml:"realms"`
	IMSIPrefixes []string `yaml:"imsi_prefixes"`
}

// Parse strictly decodes YAML (unknown fields are errors). It does not
// validate; use Store.Update or Validate afterwards.
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			// Empty/truncated input is rejected so a partial write can never
			// replace the last-known-good snapshot with an empty config.
			return nil, errors.New("config: empty document")
		}
		return nil, fmt.Errorf("config: parse yaml: %w", err)
	}
	return &c, nil
}

func isDigits(s string) bool {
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

// Validate implements Validator.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("nil config")
	}
	peers := make(map[string]struct{}, len(c.Peers))
	for i, p := range c.Peers {
		if p.Name == "" {
			return fmt.Errorf("peers[%d]: empty name", i)
		}
		if _, dup := peers[p.Name]; dup {
			return fmt.Errorf("peers[%d]: duplicate name", i)
		}
		peers[p.Name] = struct{}{}
		if p.Address == "" {
			return fmt.Errorf("peers[%d]: empty address", i)
		}
	}
	check := func(kind string, rs []Route, digits bool) error {
		for i, r := range rs {
			if r.Match == "" {
				return fmt.Errorf("routes.%s[%d]: empty match", kind, i)
			}
			if digits && !isDigits(strings.TrimPrefix(r.Match, "+")) {
				return fmt.Errorf("routes.%s[%d]: match must be digits", kind, i)
			}
			if _, ok := peers[r.Peer]; !ok {
				return fmt.Errorf("routes.%s[%d]: unknown peer", kind, i)
			}
		}
		return nil
	}
	if err := check("imsi", c.Routes.IMSI, true); err != nil {
		return err
	}
	if err := check("gt", c.Routes.GT, true); err != nil {
		return err
	}
	if err := check("apn", c.Routes.APN, false); err != nil {
		return err
	}
	for i, s := range c.Allowlist.CIDRs {
		if _, err := netip.ParsePrefix(s); err != nil {
			if _, err2 := netip.ParseAddr(s); err2 != nil {
				return fmt.Errorf("allowlist.cidrs[%d]: invalid CIDR or address", i)
			}
		}
	}
	for i, s := range c.Allowlist.IMSIPrefixes {
		if !isDigits(s) {
			return fmt.Errorf("allowlist.imsi_prefixes[%d]: must be digits", i)
		}
	}
	for i, s := range c.Allowlist.Realms {
		if s == "" {
			return fmt.Errorf("allowlist.realms[%d]: empty", i)
		}
	}
	return nil
}
