package console

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/webui"
)

// Services are the daemons the console manages.
var Services = []string{"gtp-proxy", "diameter-dra", "ss7-stp", "smsc"}

// anyService is the subject of a pull token that is valid for every service.
const anyService = "*"

func knownService(s string) bool {
	for _, n := range Services {
		if n == s {
			return true
		}
	}
	return false
}

// PullToken is a bearer credential for the config-pull endpoints. Service
// restricts it to one daemon; empty means any service.
type PullToken struct {
	Service string
	Value   string
}

// newPullAuth builds the pull authenticator. Pull tokens are deliberately
// separate from operator credentials: a daemon token can read configuration
// but never reaches the editor, simulator or audit log.
func newPullAuth(tokens []PullToken) (auth.Authenticator, error) {
	if len(tokens) == 0 {
		return nil, nil
	}
	ts := make([]auth.Token, 0, len(tokens))
	for _, t := range tokens {
		subj := t.Service
		if subj == "" {
			subj = anyService
		} else if !knownService(subj) {
			return nil, &unknownServiceError{t.Service}
		}
		ts = append(ts, auth.Token{Value: t.Value, Subject: subj, Role: auth.Viewer})
	}
	return auth.NewStatic(ts, nil)
}

type unknownServiceError struct{ name string }

func (e *unknownServiceError) Error() string {
	return "console: unknown service " + strconv.Quote(e.name) + " in pull token"
}

// pullBody renders the active snapshot canonically. Marshalling the typed
// struct (rather than echoing file bytes) makes the body, and therefore the
// ETag, identical across YAML and SQL backends for the same configuration.
func pullBody(snap *config.Snapshot[*config.Config], asJSON bool) (body []byte, ctype string, err error) {
	if asJSON {
		body, err = json.Marshal(snap.Value)
		return append(body, '\n'), "application/json", err
	}
	body, err = yaml.Marshal(snap.Value)
	return body, "application/yaml", err
}

// handlePull serves GET /api/v1/config/{service} and GET /config.yaml.
// service is empty for the latter and then requires an unrestricted token.
func (c *Console) handlePull(service string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		svc := service
		if svc == "" {
			svc = r.PathValue("service")
		}
		if svc != "" && !knownService(svc) {
			http.Error(w, "unknown service", http.StatusNotFound)
			return
		}
		p, _ := auth.FromContext(r.Context())
		if p.Subject != anyService && p.Subject != svc {
			c.web.Audit().Record(webui.Entry{Actor: "pull:" + p.Subject, Role: p.Role.String(), Action: "config-pull",
				Outcome: webui.OutcomeDenied, Summary: "token not valid for " + svc, Remote: remoteHost(r)})
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		snap := c.Store.Load()
		if snap == nil {
			http.Error(w, "no active configuration", http.StatusServiceUnavailable)
			return
		}
		asJSON := strings.Contains(r.Header.Get("Accept"), "application/json")
		body, ctype, err := pullBody(snap, asJSON)
		if err != nil {
			http.Error(w, "render failed", http.StatusInternalServerError)
			return
		}
		sum := sha256.Sum256(body)
		etag := `"` + hex.EncodeToString(sum[:16]) + `"`
		h := w.Header()
		h.Set("ETag", etag)
		h.Set("Vary", "Accept, Authorization")
		h.Set("Cache-Control", "private, no-cache")
		h.Set("X-Config-Version", strconv.FormatUint(snap.Version, 10))
		if etagMatch(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		h.Set("Content-Type", ctype)
		h.Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
	})
}

// etagMatch implements the weak comparison used by If-None-Match.
func etagMatch(header, etag string) bool {
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "*" || strings.TrimPrefix(part, "W/") == etag {
			return true
		}
	}
	return false
}
