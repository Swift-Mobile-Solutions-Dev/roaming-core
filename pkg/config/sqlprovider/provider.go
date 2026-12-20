// Package sqlprovider loads versioned configuration snapshots from a SQL
// database (PostgreSQL, MySQL or SQLite) through database/sql. Import the
// sqlprovider/drivers package for the pure-Go drivers (CGO_ENABLED=0 safe).
//
// Snapshots are immutable and published atomically; readers always see either
// the previous or the new complete revision. Any database outage or invalid
// row data keeps the last-known-good snapshot and flips Health to unhealthy.
package sqlprovider

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

// DefaultInterval is the default polling interval.
const DefaultInterval = 15 * time.Second

// Provider feeds a config.Store from a SQL database.
type Provider struct {
	db      *sql.DB
	ownsDB  bool
	dialect Dialect
	store   *config.Store[*config.Config]
	secrets []string // substrings scrubbed from every returned error

	interval    time.Duration
	pinned      uint64
	autoMigrate bool
	notify      <-chan struct{}
	log         *slog.Logger

	mu     sync.Mutex // serialises Reload; guards rev
	rev    uint64     // last revision published to the store
	health config.HealthTracker
	cancel context.CancelFunc
	done   chan struct{}
}

var _ config.Provider[*config.Config] = (*Provider)(nil)

// Option customises a Provider.
type Option func(*Provider)

// WithInterval sets the polling interval.
func WithInterval(d time.Duration) Option { return func(p *Provider) { p.interval = d } }

// WithRevision pins the provider to one revision instead of the latest.
func WithRevision(rev uint64) Option { return func(p *Provider) { p.pinned = rev } }

// WithAutoMigrate applies pending migrations during Start.
func WithAutoMigrate(on bool) Option { return func(p *Provider) { p.autoMigrate = on } }

// WithChangeNotifier triggers an immediate reload for every value received,
// in addition to polling. Wire it to PostgreSQL LISTEN/NOTIFY (Publish emits
// pg_notify('roaming_config', <revision>) on PostgreSQL) or any other signal.
func WithChangeNotifier(ch <-chan struct{}) Option { return func(p *Provider) { p.notify = ch } }

// WithLogger sets the logger. Config contents and DSNs are never logged.
func WithLogger(l *slog.Logger) Option { return func(p *Provider) { p.log = l } }

// WithSecrets registers extra strings to scrub from errors.
func WithSecrets(s ...string) Option {
	return func(p *Provider) { p.secrets = append(p.secrets, s...) }
}

// New wraps an existing *sql.DB (not closed by Close).
func New(db *sql.DB, d Dialect, store *config.Store[*config.Config], opts ...Option) *Provider {
	p := &Provider{db: db, dialect: d, store: store, interval: DefaultInterval, log: slog.Default()}
	for _, o := range opts {
		o(p)
	}
	if p.interval <= 0 {
		p.interval = DefaultInterval
	}
	return p
}

// Open connects using a database/sql driver name ("pgx", "mysql", "sqlite")
// and DSN. The DSN and its password are scrubbed from every returned error and
// are never logged. The returned Provider owns the connection pool.
func Open(driver, dsn string, store *config.Store[*config.Config], opts ...Option) (*Provider, error) {
	d, ok := DialectForDriver(driver)
	if !ok {
		return nil, errors.New("sqlprovider: unsupported driver")
	}
	secrets := secretsFromDSN(dsn)
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, errors.New("sqlprovider: open failed: " + scrub(err.Error(), secrets))
	}
	if d == SQLite && strings.Contains(dsn, "memory") {
		db.SetMaxOpenConns(1) // each in-memory connection is a separate database
	}
	p := New(db, d, store, append([]Option{WithSecrets(secrets...)}, opts...)...)
	p.ownsDB = true
	return p, nil
}

// DB exposes the underlying pool (for administration and tests).
func (p *Provider) DB() *sql.DB { return p.db }

// Health implements config.Provider.
func (p *Provider) Health() config.Health { return p.health.Health() }

// Reload loads the target revision if it differs from the one in the store.
// Failures keep the last-known-good snapshot, increment the store error
// counter and mark the provider unhealthy.
func (p *Provider) Reload(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	err := p.reload(ctx)
	if err != nil {
		p.health.Failure(err)
		return err
	}
	p.health.Success()
	return nil
}

func (p *Provider) reload(ctx context.Context) error {
	rev := p.pinned
	if rev == 0 {
		var err error
		if rev, err = p.LatestRevision(ctx); err != nil {
			p.store.Reject(err)
			return err
		}
		if rev == 0 {
			p.store.Reject(ErrNoSnapshot)
			return ErrNoSnapshot
		}
	}
	if rev == p.rev && p.store.Load() != nil {
		return nil
	}
	cfg, raw, err := p.ReadRevision(ctx, rev)
	if err != nil {
		p.store.Reject(err)
		return err
	}
	if _, err := p.store.Update(cfg, raw); err != nil { // validates; rejects itself
		return err
	}
	p.rev = rev
	return nil
}

// Start optionally migrates, performs the initial load (returning its error)
// and then reloads in the background until ctx is cancelled or Close is called.
func (p *Provider) Start(ctx context.Context) error {
	if p.autoMigrate {
		if err := p.Migrate(ctx); err != nil {
			p.health.Failure(err)
			return err
		}
	}
	if err := p.Reload(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	p.mu.Lock()
	p.cancel, p.done = cancel, done
	p.mu.Unlock()
	go func() {
		defer close(done)
		p.loop(ctx)
	}()
	return nil
}

func (p *Provider) loop(ctx context.Context) {
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case _, ok := <-p.notify:
			if !ok {
				p.notify = nil // closed: fall back to polling only
				continue
			}
		}
		if err := p.Reload(ctx); err != nil && ctx.Err() == nil {
			p.log.Error("config reload failed, keeping last-known-good", "err", err)
		}
	}
}

// Close stops the background loop and, if the provider opened the pool,
// closes it.
func (p *Provider) Close() error {
	p.mu.Lock()
	cancel, done := p.cancel, p.done
	p.cancel = nil
	p.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
	if p.ownsDB {
		if err := p.db.Close(); err != nil {
			return errors.New(scrub(err.Error(), p.secrets))
		}
	}
	return nil
}

// wrap prefixes err with context and scrubs credentials. nil stays nil;
// context errors and sql.ErrNoRows remain matchable.
func (p *Provider) wrap(what string, err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if clean := scrub(msg, p.secrets); clean != msg {
		return errors.New("sqlprovider: " + what + ": " + clean)
	}
	return &wrapped{what: what, err: err}
}

type wrapped struct {
	what string
	err  error
}

func (w *wrapped) Error() string { return "sqlprovider: " + w.what + ": " + w.err.Error() }
func (w *wrapped) Unwrap() error { return w.err }

func scrub(s string, secrets []string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[redacted]")
		}
	}
	return s
}

// secretsFromDSN extracts the DSN and any embedded password from URL-style
// ("postgres://u:pw@h/db"), MySQL-style ("u:pw@tcp(h)/db") and key=value
// ("password=pw") DSNs.
func secretsFromDSN(dsn string) []string {
	out := []string{dsn}
	if u, err := url.Parse(dsn); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			out = append(out, pw)
		}
	}
	if i := strings.LastIndex(dsn, "@"); i > 0 {
		cred := dsn[:i]
		if j := strings.Index(cred, "://"); j >= 0 {
			cred = cred[j+3:]
		}
		if k := strings.Index(cred, ":"); k >= 0 && k+1 < len(cred) {
			out = append(out, cred[k+1:])
		}
	}
	for _, f := range strings.Fields(dsn) {
		if k, v, ok := strings.Cut(f, "="); ok && strings.EqualFold(k, "password") {
			out = append(out, strings.Trim(v, "'"))
		}
	}
	return out
}
