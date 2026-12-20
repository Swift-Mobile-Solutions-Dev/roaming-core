// Package testkit provides reusable contract (conformance) helpers that
// companion daemons (gtp-proxy, diameter-dra, ss7-stp) import from their own
// tests to prove they honour the roaming-core control-plane guarantees:
//
//   - configuration reloads are atomic and fail closed (reload.go),
//   - logs never contain raw IMSIs, MSISDNs or credentials (logmask.go),
//   - the suite's Prometheus metrics are exposed and PII-free (metrics.go).
//
// Every helper accepts the minimal T interface, which *testing.T and
// *testing.B satisfy, so the helpers can themselves be unit tested.
package testkit

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

// T is the subset of testing.TB used by the helpers.
type T interface {
	Helper()
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
}

// Reloader pushes cfg through the daemon's real reload path: write the YAML
// file and call Reload, Publish a SQL revision, call the Web UI apply API,
// and so on. It may return before the new snapshot is visible (file watchers
// and pollers are asynchronous); the helpers wait for it. A rejected
// configuration may be reported either as an error or only through the
// store's error counter.
type Reloader func(ctx context.Context, cfg *config.Config) error

// ReloadOptions tunes the reload conformance checks. Zero values select
// defaults.
type ReloadOptions struct {
	Readers    int           // concurrent hot-path readers (default 8)
	Iterations int           // number of reloads to perform (default 20)
	Timeout    time.Duration // wait for a reload to become visible (default 5s)
	RejectWait time.Duration // wait for a rejection to be counted (default 500ms)
}

func (o ReloadOptions) withDefaults() ReloadOptions {
	if o.Readers <= 0 {
		o.Readers = 8
	}
	if o.Iterations <= 0 {
		o.Iterations = 20
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.RejectWait <= 0 {
		o.RejectWait = 500 * time.Millisecond
	}
	return o
}

// fingerprint canonicalises a config so values that differ only in nil versus
// empty slices (a YAML or SQL round trip) compare equal.
func fingerprint(c *config.Config) string {
	b, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Sprintf("unmarshalable:%v", err)
	}
	return string(b)
}

// AssertReloadAtomic checks that reloading through reload is atomic. While
// the daemon alternates between the given variants (at least two valid
// configs), concurrent readers calling store.Load must only ever observe
// complete snapshots equal to the initial snapshot or one of the variants
// (never a torn mix), versions must never go backwards, and every reload must
// eventually become visible. store must already hold an initial snapshot.
func AssertReloadAtomic(t T, store *config.Store[*config.Config], reload Reloader, variants []*config.Config, opts ...ReloadOptions) {
	t.Helper()
	o := pickOptions(opts)
	if len(variants) < 2 {
		t.Fatalf("testkit: AssertReloadAtomic needs at least two config variants, got %d", len(variants))
		return
	}
	initial := store.Load()
	if initial == nil {
		t.Fatalf("testkit: store has no initial snapshot")
		return
	}
	known := map[string]bool{fingerprint(initial.Value): true}
	for _, v := range variants {
		known[fingerprint(v)] = true
	}

	var (
		mu       sync.Mutex
		problems []string
	)
	report := func(format string, args ...any) {
		mu.Lock()
		problems = append(problems, fmt.Sprintf(format, args...))
		mu.Unlock()
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < o.Readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var last uint64
			for {
				select {
				case <-stop:
					return
				default:
				}
				s := store.Load()
				switch {
				case s == nil:
					report("reader observed a nil snapshot after the initial load")
					return
				case s.Version < last:
					report("snapshot version went backwards: %d after %d", s.Version, last)
					return
				case !known[fingerprint(s.Value)]:
					report("reader observed a torn or unknown snapshot at version %d", s.Version)
					return
				}
				last = s.Version
				runtime.Gosched()
			}
		}()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i := 0; i < o.Iterations; i++ {
		v := variants[i%len(variants)]
		if err := reload(ctx, v); err != nil {
			report("reload %d failed: %v", i, err)
			break
		}
		if !waitFor(o.Timeout, func() bool {
			s := store.Load()
			return s != nil && fingerprint(s.Value) == fingerprint(v)
		}) {
			report("reload %d never became visible within %s", i, o.Timeout)
			break
		}
	}
	close(stop)
	wg.Wait()

	if final := store.Load(); final != nil && final.Version <= initial.Version {
		report("snapshot version did not advance (%d -> %d)", initial.Version, final.Version)
	}
	for _, p := range problems {
		t.Errorf("testkit: reload atomicity: %s", p)
	}
}

// AssertInvalidReloadRejected checks the fail-closed contract: pushing an
// invalid config must leave the last-known-good snapshot untouched and be
// reported, either as a returned error or by incrementing store.Errors().
func AssertInvalidReloadRejected(t T, store *config.Store[*config.Config], reload Reloader, invalid *config.Config, opts ...ReloadOptions) {
	t.Helper()
	o := pickOptions(opts)
	if invalid.Validate() == nil {
		t.Fatalf("testkit: the config passed as invalid is valid")
		return
	}
	before := store.Load()
	if before == nil {
		t.Fatalf("testkit: store has no initial snapshot")
		return
	}
	errsBefore := store.Errors()
	err := reload(context.Background(), invalid)
	counted := waitFor(o.RejectWait, func() bool { return store.Errors() > errsBefore })
	if err == nil && !counted {
		t.Errorf("testkit: invalid config was neither reported as an error nor counted by the store")
	}
	if after := store.Load(); after != before {
		t.Errorf("testkit: invalid config replaced the last-known-good snapshot (version %d -> %d)", before.Version, after.Version)
	}
}

func pickOptions(opts []ReloadOptions) ReloadOptions {
	if len(opts) > 0 {
		return opts[0].withDefaults()
	}
	return ReloadOptions{}.withDefaults()
}

func waitFor(d time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(d)
	for {
		if cond() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(2 * time.Millisecond)
	}
}
