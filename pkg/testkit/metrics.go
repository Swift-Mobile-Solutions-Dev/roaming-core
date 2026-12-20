package testkit

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SuiteMetrics lists the metric families every daemon of the roaming suite is
// expected to expose once it has handled a config load and observed a peer
// (the dashboards and alert rules under monitoring/ depend on them). Names
// assume telemetry.DefaultNamespace.
var SuiteMetrics = []string{
	"roaming_config_reloads_total",
	"roaming_config_last_reload_timestamp_seconds",
	"roaming_peer_up",
}

// Sample is one exposed time series value.
type Sample struct {
	Labels map[string]string
	Value  float64
}

// Family is one metric family in the Prometheus text exposition.
type Family struct {
	Name    string
	Type    string // counter, gauge, ...
	Help    string
	Samples []Sample
}

// Exposition is a parsed /metrics scrape keyed by family name.
type Exposition map[string]*Family

// Scrape performs GET /metrics (or path) against h in-process and parses it.
func Scrape(t T, h http.Handler, path string) Exposition {
	t.Helper()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("testkit: GET %s returned status %d", path, rr.Code)
		return nil
	}
	exp, err := ParseExposition(rr.Body)
	if err != nil {
		t.Fatalf("testkit: parse exposition: %v", err)
		return nil
	}
	return exp
}

// ScrapeURL fetches url over HTTP and parses the exposition.
func ScrapeURL(t T, client *http.Client, url string) Exposition {
	t.Helper()
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("testkit: scrape %s: %v", url, err)
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("testkit: scrape %s: status %d", url, resp.StatusCode)
		return nil
	}
	exp, err := ParseExposition(resp.Body)
	if err != nil {
		t.Fatalf("testkit: parse exposition: %v", err)
		return nil
	}
	return exp
}

// ParseExposition parses the Prometheus text format (version 0.0.4).
func ParseExposition(r io.Reader) (Exposition, error) {
	exp := Exposition{}
	fam := func(n string) *Family {
		f, ok := exp[n]
		if !ok {
			f = &Family{Name: n}
			exp[n] = f
		}
		return f
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "":
		case strings.HasPrefix(line, "# TYPE "):
			if p := strings.Fields(line[len("# TYPE "):]); len(p) == 2 {
				fam(p[0]).Type = p[1]
			}
		case strings.HasPrefix(line, "# HELP "):
			name, help, _ := strings.Cut(line[len("# HELP "):], " ")
			fam(name).Help = help
		case strings.HasPrefix(line, "#"):
		default:
			name, s, err := parseSample(line)
			if err != nil {
				return nil, err
			}
			f := fam(name)
			f.Samples = append(f.Samples, s)
		}
	}
	return exp, sc.Err()
}

func parseSample(line string) (string, Sample, error) {
	s := Sample{Labels: map[string]string{}}
	i := strings.IndexAny(line, "{ ")
	if i < 0 {
		return "", s, fmt.Errorf("malformed sample %q", line)
	}
	name, rest := line[:i], line[i:]
	if rest[0] == '{' {
		end, err := parseLabels(rest, s.Labels)
		if err != nil {
			return "", s, err
		}
		rest = rest[end:]
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return "", s, fmt.Errorf("sample %q has no value", name)
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return "", s, fmt.Errorf("sample %q: %w", name, err)
	}
	s.Value = v
	return name, s, nil
}

// parseLabels reads `{k="v",...}` from the start of in and returns the index
// just past the closing brace.
func parseLabels(in string, out map[string]string) (int, error) {
	i := 1
	for i < len(in) {
		if in[i] == '}' {
			return i + 1, nil
		}
		if in[i] == ',' || in[i] == ' ' {
			i++
			continue
		}
		eq := strings.IndexByte(in[i:], '=')
		if eq < 0 || i+eq+1 >= len(in) || in[i+eq+1] != '"' {
			return 0, fmt.Errorf("malformed labels %q", in)
		}
		key := in[i : i+eq]
		var val strings.Builder
		j := i + eq + 2
		for ; j < len(in) && in[j] != '"'; j++ {
			if in[j] == '\\' && j+1 < len(in) {
				j++
				switch in[j] {
				case 'n':
					val.WriteByte('\n')
				default:
					val.WriteByte(in[j])
				}
				continue
			}
			val.WriteByte(in[j])
		}
		if j >= len(in) {
			return 0, fmt.Errorf("unterminated label value in %q", in)
		}
		out[key] = val.String()
		i = j + 1
	}
	return 0, fmt.Errorf("unterminated labels %q", in)
}

// AssertMetricsExposed fails unless every named family is present with a
// declared type and at least one sample. Vector metrics only appear once a
// label combination has been observed, so exercise the daemon first.
func AssertMetricsExposed(t T, exp Exposition, names ...string) {
	t.Helper()
	for _, n := range names {
		f, ok := exp[n]
		switch {
		case !ok:
			t.Errorf("testkit: metric %q is not exposed", n)
		case f.Type == "":
			t.Errorf("testkit: metric %q has no # TYPE line", n)
		case len(f.Samples) == 0:
			t.Errorf("testkit: metric %q has no samples", n)
		}
	}
}

var (
	reIMSILike   = regexp.MustCompile(`\d{14,15}`)
	piiLabelKeys = []string{"imsi", "msisdn", "token", "password", "secret", "dsn"}
)

// AssertMetricsPIIFree fails if any label key names a subscriber identifier
// or credential, or any label value looks like an IMSI or MSISDN. Label
// "peer" must only carry bounded configured peer names, never identifiers.
func AssertMetricsPIIFree(t T, exp Exposition) {
	t.Helper()
	names := make([]string, 0, len(exp))
	for n := range exp {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, s := range exp[n].Samples {
			for k, v := range s.Labels {
				for _, bad := range piiLabelKeys {
					if strings.EqualFold(k, bad) {
						t.Errorf("testkit: metric %q has forbidden label key %q", n, k)
					}
				}
				if reIMSILike.MatchString(v) || (strings.HasPrefix(v, "+") && len(v) >= 9) {
					t.Errorf("testkit: metric %q label %q carries an identifier-like value", n, k)
				}
			}
		}
	}
}

// Value returns the value of the first sample of family name whose labels
// include all of want, and whether one exists.
func (e Exposition) Value(name string, want map[string]string) (float64, bool) {
	f, ok := e[name]
	if !ok {
		return 0, false
	}
outer:
	for _, s := range f.Samples {
		for k, v := range want {
			if s.Labels[k] != v {
				continue outer
			}
		}
		return s.Value, true
	}
	return 0, false
}
