// Package yamlprovider loads configuration from a YAML file and reloads it
// atomically on SIGHUP and filesystem changes (including atomic rename and
// Kubernetes ConfigMap "..data" symlink swaps).
package yamlprovider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

// DefaultDebounce coalesces bursts of filesystem events.
const DefaultDebounce = 100 * time.Millisecond

// Provider feeds a config.Store from a YAML file.
type Provider[T config.Validator] struct {
	path     string
	store    *config.Store[T]
	decode   func([]byte) (T, error)
	debounce time.Duration
	signals  bool
	log      *slog.Logger
	reloadMu sync.Mutex
	health   config.HealthTracker
	cancel   context.CancelFunc
	done     chan struct{}
}

var _ config.Provider[*config.Config] = (*Provider[*config.Config])(nil)

// Health implements config.Provider.
func (p *Provider[T]) Health() config.Health { return p.health.Health() }

// Close stops the background watcher and waits for it to exit.
func (p *Provider[T]) Close() error {
	p.reloadMu.Lock()
	cancel, done := p.cancel, p.done
	p.reloadMu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
	return nil
}

// Option customises a Provider.
type Option func(*options)

type options struct {
	debounce time.Duration
	signals  bool
	log      *slog.Logger
}

// WithDebounce overrides the fsnotify debounce interval.
func WithDebounce(d time.Duration) Option { return func(o *options) { o.debounce = d } }

// WithSIGHUP enables or disables SIGHUP reloads (default enabled).
func WithSIGHUP(on bool) Option { return func(o *options) { o.signals = on } }

// WithLogger sets the logger. Never log config contents through it.
func WithLogger(l *slog.Logger) Option { return func(o *options) { o.log = l } }

// New creates a Provider. decode turns file bytes into a config value.
func New[T config.Validator](path string, store *config.Store[T], decode func([]byte) (T, error), opts ...Option) *Provider[T] {
	o := options{debounce: DefaultDebounce, signals: true, log: slog.Default()}
	for _, f := range opts {
		f(&o)
	}
	return &Provider[T]{path: path, store: store, decode: decode, debounce: o.debounce, signals: o.signals, log: o.log}
}

// NewConfig is a convenience constructor for the shared config.Config schema.
func NewConfig(path string, store *config.Store[*config.Config], opts ...Option) *Provider[*config.Config] {
	return New(path, store, config.Parse, opts...)
}

// Reload reads, decodes, validates and publishes the file. On any failure the
// last-known-good snapshot is retained and the store error counter increments.
func (p *Provider[T]) Reload() error {
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()
	raw, err := os.ReadFile(p.path)
	if err != nil {
		err = fmt.Errorf("yamlprovider: read: %w", err)
		p.store.Reject(err)
		p.health.Failure(err)
		return err
	}
	v, err := p.decode(raw)
	if err != nil {
		p.store.Reject(err)
		p.health.Failure(err)
		return err
	}
	if _, err = p.store.Update(v, raw); err != nil {
		p.health.Failure(err)
		return err
	}
	p.health.Success()
	return nil
}

// Start performs the initial load (returning its error), arms the file watch
// and SIGHUP handler synchronously, then reloads in the background until ctx
// is cancelled.
func (p *Provider[T]) Start(ctx context.Context) error {
	abs, err := filepath.Abs(p.path)
	if err != nil {
		return err
	}
	p.path = abs
	if err := p.Reload(); err != nil {
		return err
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	// Watch the directory so rename/symlink swaps are observed.
	if err := w.Add(filepath.Dir(abs)); err != nil {
		_ = w.Close()
		return err
	}
	var sigc chan os.Signal
	if p.signals {
		sigc = make(chan os.Signal, 1)
		signal.Notify(sigc, syscall.SIGHUP)
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	p.reloadMu.Lock()
	p.cancel, p.done = cancel, done
	p.reloadMu.Unlock()
	go func() {
		defer close(done)
		p.loop(ctx, w, sigc)
	}()
	return nil
}

func (p *Provider[T]) loop(ctx context.Context, w *fsnotify.Watcher, sigc chan os.Signal) {
	defer func() { _ = w.Close() }()
	if sigc != nil {
		defer signal.Stop(sigc)
	}
	base := filepath.Base(p.path)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	reload := func(why string) {
		if err := p.Reload(); err != nil {
			p.log.Error("config reload failed, keeping last-known-good", "trigger", why, "err", err)
			return
		}
		p.log.Info("config reloaded", "trigger", why)
	}
	const relevant = fsnotify.Write | fsnotify.Create | fsnotify.Rename | fsnotify.Remove
	for {
		select {
		case <-ctx.Done():
			return
		case <-sigc:
			reload("sighup")
		case ev, ok := <-w.Events:
			if !ok {
				return
			}
			n := filepath.Base(ev.Name)
			if (n == base || n == "..data") && ev.Op&relevant != 0 {
				timer.Reset(p.debounce)
			}
		case err, ok := <-w.Errors:
			if !ok {
				return
			}
			if !errors.Is(err, fsnotify.ErrEventOverflow) {
				p.log.Error("config watcher error", "err", err)
			}
			timer.Reset(p.debounce)
		case <-timer.C:
			reload("fsnotify")
		}
	}
}
