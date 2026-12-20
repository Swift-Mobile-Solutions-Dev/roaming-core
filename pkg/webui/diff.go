package webui

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

const (
	maxLCSCells  = 4_000_000
	diffContext  = 3
	hunkSplitMsg = "..."
)

// Diff is a staged-vs-active change preview.
type Diff struct {
	Changed  bool     `json:"changed"`
	Added    int      `json:"added"`
	Removed  int      `json:"removed"`
	Sections []string `json:"sections"`
	Lines    []string `json:"lines"` // " ctx", "+add", "-del"; "..." separates hunks
}

// Summary is a one-line description safe for the audit log.
func (d Diff) Summary() string {
	if !d.Changed {
		return "no changes"
	}
	return fmt.Sprintf("changed %s (+%d/-%d lines)", strings.Join(d.Sections, ", "), d.Added, d.Removed)
}

func marshalYAML(c *config.Config) ([]byte, error) { return yaml.Marshal(c) }

// computeDiff compares two configs as canonical YAML documents.
func computeDiff(oldC, newC *config.Config) (Diff, error) {
	a, err := marshalYAML(oldC)
	if err != nil {
		return Diff{}, err
	}
	b, err := marshalYAML(newC)
	if err != nil {
		return Diff{}, err
	}
	ops := lineDiff(splitLines(string(a)), splitLines(string(b)))
	d := Diff{Sections: changedSections(oldC, newC), Lines: []string{}}
	for _, o := range ops {
		switch o.kind {
		case '+':
			d.Added++
		case '-':
			d.Removed++
		}
	}
	d.Changed = d.Added+d.Removed > 0
	d.Lines = hunks(ops)
	return d, nil
}

func splitLines(s string) []string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func changedSections(a, b *config.Config) []string {
	out := []string{}
	for _, s := range []struct {
		name string
		x, y any
	}{
		{"peers", a.Peers, b.Peers},
		{"routes.imsi", a.Routes.IMSI, b.Routes.IMSI},
		{"routes.gt", a.Routes.GT, b.Routes.GT},
		{"routes.apn", a.Routes.APN, b.Routes.APN},
		{"allowlist", a.Allowlist, b.Allowlist},
		{"modes", a.Modes, b.Modes},
	} {
		// Canonical YAML makes nil and empty collections compare equal.
		x, _ := yaml.Marshal(s.x)
		y, _ := yaml.Marshal(s.y)
		if string(x) != string(y) {
			out = append(out, s.name)
		}
	}
	return out
}

type op struct {
	kind byte // ' ', '+', '-'
	text string
}

// lineDiff computes an LCS-based edit script after trimming the common
// prefix and suffix. Oversized middles degrade to delete-all/insert-all.
func lineDiff(a, b []string) []op {
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	var out []op
	for _, l := range a[:pre] {
		out = append(out, op{' ', l})
	}
	ma, mb := a[pre:len(a)-suf], b[pre:len(b)-suf]
	out = append(out, middleDiff(ma, mb)...)
	for _, l := range a[len(a)-suf:] {
		out = append(out, op{' ', l})
	}
	return out
}

func middleDiff(a, b []string) []op {
	var out []op
	if len(a)*len(b) > maxLCSCells {
		for _, l := range a {
			out = append(out, op{'-', l})
		}
		for _, l := range b {
			out = append(out, op{'+', l})
		}
		return out
	}
	// lcs[i][j] = LCS length of a[i:], b[j:]
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			out = append(out, op{' ', a[i]})
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			out = append(out, op{'-', a[i]})
			i++
		default:
			out = append(out, op{'+', b[j]})
			j++
		}
	}
	for ; i < len(a); i++ {
		out = append(out, op{'-', a[i]})
	}
	for ; j < len(b); j++ {
		out = append(out, op{'+', b[j]})
	}
	return out
}

// hunks renders ops, keeping only diffContext lines around changes. Every
// line is redacted before leaving the server.
func hunks(ops []op) []string {
	keep := make([]bool, len(ops))
	for i, o := range ops {
		if o.kind == ' ' {
			continue
		}
		for k := max(0, i-diffContext); k <= min(len(ops)-1, i+diffContext); k++ {
			keep[k] = true
		}
	}
	out := []string{}
	skipped := false
	for i, o := range ops {
		if !keep[i] {
			skipped = true
			continue
		}
		if skipped && len(out) > 0 {
			out = append(out, hunkSplitMsg)
		}
		skipped = false
		out = append(out, string(o.kind)+Redact(o.text))
	}
	return out
}
