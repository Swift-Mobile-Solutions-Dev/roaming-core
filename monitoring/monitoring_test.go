package monitoring

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"gopkg.in/yaml.v3"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/telemetry"
)

var (
	reMetric = regexp.MustCompile(`roaming_[a-z_]+`)
	reFQName = regexp.MustCompile(`fqName: "([^"]+)"`)
)

// knownMetrics returns every metric name the telemetry package defines.
func knownMetrics(t *testing.T) map[string]bool {
	t.Helper()
	m, err := telemetry.New(prometheus.NewRegistry(), "")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, c := range m.Collectors() {
		ch := make(chan *prometheus.Desc, 8)
		go func() { c.Describe(ch); close(ch) }()
		for d := range ch {
			names[reFQName.FindStringSubmatch(d.String())[1]] = true
		}
	}
	return names
}

func TestScrapeConfigParses(t *testing.T) {
	var doc struct {
		ScrapeConfigs []struct {
			JobName string `yaml:"job_name"`
		} `yaml:"scrape_configs"`
	}
	b, err := os.ReadFile("prometheus/scrape-configs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(b, &doc); err != nil || len(doc.ScrapeConfigs) != 3 {
		t.Fatalf("scrape config: %v %+v", err, doc)
	}
}

func TestAlertsParseAndReferenceKnownMetrics(t *testing.T) {
	var doc struct {
		Groups []struct {
			Rules []struct {
				Alert string `yaml:"alert"`
				Expr  string `yaml:"expr"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	b, err := os.ReadFile("alertmanager/alerts.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	known := knownMetrics(t)
	seen := map[string]bool{}
	for _, g := range doc.Groups {
		for _, r := range g.Rules {
			seen[r.Alert] = true
			for _, n := range reMetric.FindAllString(r.Expr, -1) {
				if !known[n] {
					t.Errorf("%s references unknown metric %s", r.Alert, n)
				}
			}
		}
	}
	for _, want := range []string{"RoamingPeerDown", "RoamingPeerRTTSpike", "RoamingPeerRestart",
		"RoamingConfigReloadFailure", "RoamingTableSaturation", "RoamingSecurityDropSpike"} {
		if !seen[want] {
			t.Errorf("missing alert %s", want)
		}
	}
}

func TestDashboardsParse(t *testing.T) {
	files, _ := filepath.Glob("grafana/dashboards/*.json")
	if len(files) < 4 {
		t.Fatalf("want >=4 dashboards, got %d", len(files))
	}
	known := knownMetrics(t)
	uids := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			UID    string `json:"uid"`
			Title  string `json:"title"`
			Panels []struct {
				Targets []struct {
					Expr string `json:"expr"`
				} `json:"targets"`
			} `json:"panels"`
		}
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if d.UID == "" || d.Title == "" || len(d.Panels) == 0 || uids[d.UID] {
			t.Errorf("%s: invalid or duplicate uid/title/panels", f)
		}
		uids[d.UID] = true
		for _, p := range d.Panels {
			for _, tg := range p.Targets {
				for _, n := range reMetric.FindAllString(tg.Expr, -1) {
					if !known[strings.TrimSuffix(n, "_")] {
						t.Errorf("%s references unknown metric %s", f, n)
					}
				}
			}
		}
	}
}
