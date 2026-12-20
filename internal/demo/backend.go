package demo

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/sqlprovider"
	_ "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/sqlprovider/drivers" // register "sqlite"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/yamlprovider"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/webui"
)

// Supported configuration backends.
const (
	BackendYAML   = "yaml"
	BackendSQLite = "sqlite"
)

//go:embed seed.yaml
var seedYAML []byte

// backend is a started provider plus the Applier that writes back to it.
type backend struct {
	provider webui.HealthSource
	applier  webui.Applier
	closer   func() error
}

func startBackend(ctx context.Context, kind, dir string, store *config.Store[*config.Config], log *slog.Logger) (*backend, error) {
	switch kind {
	case BackendYAML:
		return startYAML(ctx, dir, store, log)
	case BackendSQLite:
		return startSQLite(ctx, dir, store, log)
	}
	return nil, fmt.Errorf("demo: unknown backend %q (want %q or %q)", kind, BackendYAML, BackendSQLite)
}

func startYAML(ctx context.Context, dir string, store *config.Store[*config.Config], log *slog.Logger) (*backend, error) {
	path := filepath.Join(dir, "config.yaml")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := os.WriteFile(path, seedYAML, 0o600); err != nil {
			return nil, fmt.Errorf("demo: seed config: %w", err)
		}
	}
	p := yamlprovider.NewConfig(path, store, yamlprovider.WithLogger(log))
	if err := p.Start(ctx); err != nil {
		return nil, fmt.Errorf("demo: start yaml provider: %w", err)
	}
	return &backend{provider: p, applier: webui.YAMLFileApplier(path), closer: p.Close}, nil
}

func startSQLite(ctx context.Context, dir string, store *config.Store[*config.Config], log *slog.Logger) (*backend, error) {
	dsn := "file:" + filepath.Join(dir, "config.db") + "?_pragma=busy_timeout(5000)"
	p, err := sqlprovider.Open("sqlite", dsn, store, sqlprovider.WithLogger(log), sqlprovider.WithInterval(time.Second))
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*backend, error) {
		_ = p.Close()
		return nil, err
	}
	if err := p.Migrate(ctx); err != nil {
		return fail(err)
	}
	rev, err := p.LatestRevision(ctx)
	if err != nil {
		return fail(err)
	}
	if rev == 0 {
		seed, err := config.Parse(seedYAML)
		if err != nil {
			return fail(err)
		}
		if _, err := p.Publish(ctx, seed, "seed"); err != nil {
			return fail(err)
		}
	}
	if err := p.Start(ctx); err != nil {
		return fail(err)
	}
	apply := webui.ApplierFunc(func(ctx context.Context, cfg *config.Config, _ []byte) error {
		_, err := p.Publish(ctx, cfg, "webui")
		return err
	})
	return &backend{provider: p, applier: apply, closer: p.Close}, nil
}
