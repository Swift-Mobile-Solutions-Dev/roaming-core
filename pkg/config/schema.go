package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/allowlist"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/routing"
)

// Config is the shared control-plane configuration schema.
type Config struct {
	Peers     []Peer          `yaml:"peers" json:"peers"`
	Routes    Routes          `yaml:"routes" json:"routes"`
	Allowlist AllowlistConfig `yaml:"allowlist" json:"allowlist"`
	// Modes holds named operational feature toggles (for example
	// "maintenance": true). Names are free-form but must be non-empty.
	Modes map[string]bool `yaml:"modes,omitempty" json:"modes,omitempty"`
}

// Peer describes a remote endpoint.
type Peer struct {
	Name    string `yaml:"name" json:"name"`
	Address string `yaml:"address" json:"address"`
	Realm   string `yaml:"realm,omitempty" json:"realm,omitempty"`
}

// Route maps a prefix/pattern to a peer.
type Route struct {
	Match    string `yaml:"match" json:"match"`
	Peer     string `yaml:"peer" json:"peer"`
	Priority int    `yaml:"priority,omitempty" json:"priority,omitempty"`
	Name     string `yaml:"name,omitempty" json:"name,omitempty"`
}

// Routes groups routing tables by key type.
type Routes struct {
	IMSI []Route `yaml:"imsi" json:"imsi"`
	GT   []Route `yaml:"gt" json:"gt"`
	APN  []Route `yaml:"apn" json:"apn"`
}

// AllowlistConfig lists permitted sources. Empty lists deny everything.
type AllowlistConfig struct {
	CIDRs        []string `yaml:"cidrs" json:"cidrs"`
	PointCodes   []uint32 `yaml:"point_codes" json:"point_codes"`
	Realms       []string `yaml:"realms" json:"realms"`
	IMSIPrefixes []string `yaml:"imsi_prefixes" json:"imsi_prefixes"`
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
		if !validateAddress(p.Address) {
			return fmt.Errorf("peers[%d]: address must be an IP or host:port", i)
		}
	}
	for name := range c.Modes {
		if name == "" {
			return errors.New("modes: empty name")
		}
	}
	if err := c.validateRoutes(peers); err != nil {
		return err
	}
	_, err := allowlist.New(allowlist.Spec{
		CIDRs:        c.Allowlist.CIDRs,
		PointCodes:   c.Allowlist.PointCodes,
		Realms:       c.Allowlist.Realms,
		IMSIPrefixes: c.Allowlist.IMSIPrefixes,
	})
	return err
}

// validateAddress accepts an IP, ip:port, or host:port.
func validateAddress(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

// validateRoutes inserts every route into throwaway matchers so validation
// and consumption share one source of truth.
func (c *Config) validateRoutes(peers map[string]struct{}) error {
	check := func(kind string, rs []Route, ins func(routing.Route) error) error {
		for i, r := range rs {
			if r.Match == "" {
				return fmt.Errorf("routes.%s[%d]: empty match", kind, i)
			}
			if _, ok := peers[r.Peer]; !ok {
				return fmt.Errorf("routes.%s[%d]: unknown peer", kind, i)
			}
			rr := routing.Route{Match: r.Match, Target: r.Peer, Priority: r.Priority, Name: r.Name}
			if err := ins(rr); err != nil {
				return fmt.Errorf("routes.%s[%d]: %w", kind, i, err)
			}
		}
		return nil
	}
	imsi := routing.NewDigitTrie()
	if err := check("imsi", c.Routes.IMSI, func(r routing.Route) error {
		// "+" is only meaningful for global titles.
		if strings.HasPrefix(r.Match, "+") {
			return errors.New("'+' not allowed in IMSI match")
		}
		return imsi.Insert(r)
	}); err != nil {
		return err
	}
	if err := check("gt", c.Routes.GT, routing.NewDigitTrie().Insert); err != nil {
		return err
	}
	return check("apn", c.Routes.APN, routing.NewAPNMatcher().Insert)
}
