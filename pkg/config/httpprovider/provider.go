// Package httpprovider polls an HTTP(S) endpoint that serves JSON or YAML
// configuration snapshots and publishes them to a config.Store. It supports
// ETag revalidation, bearer/header auth, custom TLS, jittered exponential
// backoff and keeps the last-known-good snapshot on any failure.
package httpprovider

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

// Defaults.
const (
	DefaultInterval    = 30 * time.Second
	DefaultTimeout     = 10 * time.Second
	DefaultMaxBackoff  = 5 * time.Minute
	DefaultMaxBodySize = 8 << 20
)

// Decoder turns a response body into a config value.
type Decoder[T config.Validator] func(body []byte, contentType string) (T, error)

// Provider polls a URL and feeds a config.Store.
type Provider[T config.Validator] struct {
	url    string
	store  *config.Store[T]
	decode Decoder[T]
	o      options

	pollMu sync.Mutex // serialises Poll; guards etag
	etag   string

	health config.HealthTracker
	cancel context.CancelFunc
	done   chan struct{}
}

var _ config.Provider[*config.Config] = (*Provider[*config.Config])(nil)

type options struct {
	interval, timeout, maxBackoff time.Duration
	maxBody                       int64
	headers                       http.Header
	tls                           *tls.Config
	client                        *http.Client
	log                           *slog.Logger
}

// Option customises a Provider.
type Option func(*options)

// WithInterval sets the polling interval.
func WithInterval(d time.Duration) Option { return func(o *options) { o.interval = d } }

// WithTimeout sets the per-request timeout.
func WithTimeout(d time.Duration) Option { return func(o *options) { o.timeout = d } }

// WithMaxBackoff caps the failure backoff.
func WithMaxBackoff(d time.Duration) Option { return func(o *options) { o.maxBackoff = d } }

// WithMaxBodySize caps accepted response bytes.
func WithMaxBodySize(n int64) Option { return func(o *options) { o.maxBody = n } }

// WithBearerToken sends "Authorization: Bearer <token>".
func WithBearerToken(token string) Option { return WithHeader("Authorization", "Bearer "+token) }

// WithHeader adds a request header (e.g. an API key). Values are never logged.
func WithHeader(k, v string) Option {
	return func(o *options) { o.headers.Set(k, v) }
}

// WithTLSConfig sets the client TLS configuration (CA pool, client certs).
// Ignored when WithHTTPClient is used.
func WithTLSConfig(c *tls.Config) Option { return func(o *options) { o.tls = c } }

// WithHTTPClient supplies a fully custom client (its Timeout is respected).
func WithHTTPClient(c *http.Client) Option { return func(o *options) { o.client = c } }

// WithLogger sets the logger. Config contents and URLs are never logged.
func WithLogger(l *slog.Logger) Option { return func(o *options) { o.log = l } }

// New creates a Provider.
func New[T config.Validator](rawURL string, store *config.Store[T], decode Decoder[T], opts ...Option) (*Provider[T], error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("httpprovider: url must be absolute http(s)")
	}
	o := options{
		interval: DefaultInterval, timeout: DefaultTimeout, maxBackoff: DefaultMaxBackoff,
		maxBody: DefaultMaxBodySize, headers: http.Header{}, log: slog.Default(),
	}
	for _, f := range opts {
		f(&o)
	}
	if o.interval <= 0 {
		o.interval = DefaultInterval
	}
	if o.client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if o.tls != nil {
			tr.TLSClientConfig = o.tls.Clone()
		}
		o.client = &http.Client{Transport: tr, Timeout: o.timeout}
	}
	return &Provider[T]{url: rawURL, store: store, decode: decode, o: o}, nil
}

// NewConfig is a convenience constructor for the shared config.Config schema.
func NewConfig(rawURL string, store *config.Store[*config.Config], opts ...Option) (*Provider[*config.Config], error) {
	return New(rawURL, store, DecodeConfig, opts...)
}

// Health implements config.Provider.
func (p *Provider[T]) Health() config.Health { return p.health.Health() }

// Poll performs one fetch. A 304 revalidates the current snapshot; any error
// leaves the last-known-good snapshot untouched and increments store errors.
func (p *Provider[T]) Poll(ctx context.Context) error {
	p.pollMu.Lock()
	defer p.pollMu.Unlock()
	err := p.poll(ctx)
	if err != nil {
		var c counted
		if errors.As(err, &c) {
			err = c.error
		} else {
			p.store.Reject(err)
		}
		p.health.Failure(err)
		return err
	}
	p.health.Success()
	return nil
}

func (p *Provider[T]) poll(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
	if err != nil {
		return errors.New("httpprovider: build request failed")
	}
	req.Header.Set("Accept", "application/json, application/yaml;q=0.9, text/yaml;q=0.9")
	for k, vs := range p.o.headers {
		req.Header[k] = append([]string(nil), vs...)
	}
	// Only revalidate if we actually hold a snapshot for this ETag.
	if p.etag != "" && p.store.Load() != nil {
		req.Header.Set("If-None-Match", p.etag)
	}
	resp, err := p.o.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // url.Error embeds the URL, which may carry secrets
			err = ue.Err
		}
		return fmt.Errorf("httpprovider: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	switch {
	case resp.StatusCode == http.StatusNotModified:
		if p.store.Load() == nil {
			return errors.New("httpprovider: unexpected 304 without snapshot")
		}
		return nil
	case resp.StatusCode != http.StatusOK:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return &StatusError{Code: resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, p.o.maxBody+1))
	if err != nil {
		return fmt.Errorf("httpprovider: read body: %w", err)
	}
	if int64(len(body)) > p.o.maxBody {
		return errors.New("httpprovider: response body too large")
	}
	sum := sha256.Sum256(body)
	if cur := p.store.Load(); cur != nil && cur.Hash == hex.EncodeToString(sum[:]) {
		p.etag = resp.Header.Get("ETag")
		return nil // identical content: don't bump the version
	}
	v, err := p.decode(body, resp.Header.Get("Content-Type"))
	if err != nil {
		return err
	}
	if _, err := p.store.Update(v, body); err != nil {
		return counted{err}
	}
	p.etag = resp.Header.Get("ETag") // only remembered once accepted
	return nil
}

// counted marks errors the store has already recorded (Store.Update rejects
// invalid snapshots itself) so Poll does not double count them.
type counted struct{ error }

func (c counted) Unwrap() error { return c.error }

// StatusError is returned for unexpected HTTP status codes.
type StatusError struct{ Code int }

func (e *StatusError) Error() string {
	return fmt.Sprintf("httpprovider: unexpected status %d", e.Code)
}

// Start performs the initial poll (returning its error) and then polls in the
// background until ctx is cancelled or Close is called.
func (p *Provider[T]) Start(ctx context.Context) error {
	if err := p.Poll(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	p.pollMu.Lock()
	p.cancel, p.done = cancel, make(chan struct{})
	done := p.done
	p.pollMu.Unlock()
	go func() {
		defer close(done)
		p.loop(ctx)
	}()
	return nil
}

func (p *Provider[T]) loop(ctx context.Context) {
	t := time.NewTimer(p.delay(0))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := p.Poll(ctx); err != nil && ctx.Err() == nil {
			p.o.log.Error("config poll failed, keeping last-known-good", "err", err)
		}
		t.Reset(p.delay(p.health.Health().ConsecutiveFailures))
	}
}

// delay returns the wait before the next poll: the interval (±10% jitter) when
// healthy, otherwise exponential backoff with full jitter in [d/2, d].
func (p *Provider[T]) delay(failures uint64) time.Duration {
	base := p.o.interval
	if failures == 0 {
		return base - base/10 + time.Duration(rand.Int64N(int64(base/5)+1))
	}
	d := base
	for i := uint64(0); i < failures && d < p.o.maxBackoff; i++ {
		d *= 2
	}
	d = min(d, p.o.maxBackoff)
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1))
}

// Close stops the poller and waits for it to exit. Idempotent.
func (p *Provider[T]) Close() error {
	p.pollMu.Lock()
	cancel, done := p.cancel, p.done
	p.pollMu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
	return nil
}
