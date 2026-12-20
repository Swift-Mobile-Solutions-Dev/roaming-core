package console

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/webui"
)

const (
	maxBody = 1 << 20
	// loginWindow bounds how often one subject/remote pair is re-audited as a
	// login, so an API client polling every second does not flood the log.
	loginWindow  = 30 * time.Minute
	maxLoginKeys = 4096
	// auditTailBytes bounds how much of the audit file the history API reads.
	auditTailBytes = 1 << 20
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": webui.Redact(msg)})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("invalid JSON body: trailing data")
	}
	return nil
}

func remoteHost(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// operator wraps h with authentication, a minimum role, CSRF protection and
// login auditing.
func (c *Console) operator(min auth.Role, h http.HandlerFunc) http.Handler {
	return c.guard.Require(min, c.noteLogin(auth.CSRF(h)))
}

// onDeny audits rejected requests on console-owned routes (the mounted editor
// audits its own).
func (c *Console) onDeny(r *http.Request, p *auth.Principal, status int) {
	e := webui.Entry{Action: "access", Outcome: webui.OutcomeDenied, Remote: remoteHost(r), Actor: "unauthenticated", Role: auth.None.String(),
		Summary: r.Method + " " + r.URL.Path + " -> " + http.StatusText(status)}
	if p != nil {
		e.Actor, e.Role = p.Subject, p.Role.String()
	}
	c.web.Audit().Record(e)
}

// noteLogin records the first authenticated request of a subject/remote pair
// (and again after loginWindow) as a "login" audit entry.
func (c *Console) noteLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := auth.FromContext(r.Context()); ok {
			c.recordLogin(r, p)
		}
		next.ServeHTTP(w, r)
	})
}

// withLogin audits logins for a handler that does its own authorisation (the
// mounted editor). Unauthenticated requests pass through untouched so the
// editor can reject and audit them itself.
func (c *Console) withLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, err := c.opts.Auth.Authenticate(r); err == nil && p != nil {
			c.recordLogin(r, p)
		}
		next.ServeHTTP(w, r)
	})
}

func (c *Console) recordLogin(r *http.Request, p *auth.Principal) {
	key := p.Subject + "|" + remoteHost(r)
	now := time.Now()
	c.loginMu.Lock()
	if last, ok := c.logins[key]; ok && now.Sub(last) < loginWindow {
		c.loginMu.Unlock()
		return
	}
	if len(c.logins) >= maxLoginKeys {
		c.logins = map[string]time.Time{}
	}
	c.logins[key] = now
	c.loginMu.Unlock()
	c.web.Audit().Record(webui.Entry{Actor: p.Subject, Role: p.Role.String(), Action: "login", Outcome: webui.OutcomeOK,
		Summary: "authenticated via " + p.Method, Remote: remoteHost(r)})
}

func (c *Console) handleFleet(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"daemons": c.fleet.Status(r.Context())}
	if snap := c.Store.Load(); snap != nil {
		out["config_version"] = snap.Version
	}
	writeJSON(w, http.StatusOK, out)
}

// handleAuditHistory returns persisted audit entries (newest first), which
// survive restarts unlike the in-memory log shown by the editor.
func (c *Console) handleAuditHistory(w http.ResponseWriter, r *http.Request) {
	if c.audit == nil {
		writeJSONError(w, http.StatusNotFound, "persistent audit log is not enabled")
		return
	}
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeJSONError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = n
	}
	entries, err := c.audit.tail(limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "reading audit log failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// auditFile appends audit entries as JSON lines (mode 0600).
type auditFile struct {
	mu   sync.Mutex
	f    *os.File
	path string
}

func openAuditFile(path string) (*auditFile, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("console: open audit log: %w", err)
	}
	return &auditFile{f: f, path: path}, nil
}

// write is the webui.Options.AuditSink. Entries are already redacted.
func (a *auditFile) write(e webui.Entry) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _ = a.f.Write(append(b, '\n'))
}

func (a *auditFile) close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.f.Close()
}

// tail returns up to limit entries, newest first, from the last auditTailBytes
// of the file.
func (a *auditFile) tail(limit int) ([]webui.Entry, error) {
	a.mu.Lock()
	_ = a.f.Sync()
	a.mu.Unlock()
	f, err := os.Open(a.path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	skipFirst := false
	if fi.Size() > auditTailBytes {
		if _, err := f.Seek(fi.Size()-auditTailBytes, io.SeekStart); err != nil {
			return nil, err
		}
		skipFirst = true // the first line is probably truncated
	}
	var all []webui.Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		if skipFirst {
			skipFirst = false
			continue
		}
		var e webui.Entry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			all = append(all, e)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	out := make([]webui.Entry, 0, min(limit, len(all)))
	for i := len(all) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, all[i])
	}
	return out, nil
}
