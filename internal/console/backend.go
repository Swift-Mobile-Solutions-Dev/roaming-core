package console

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/sqlprovider"
	_ "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/sqlprovider/drivers" // register pgx, mysql, sqlite
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/yamlprovider"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/webui"
)

// Supported backing stores.
const (
	// BackendYAML is the default no-database mode: one YAML file managed by
	// the console and served to daemons over HTTP (or a shared volume).
	BackendYAML = "yaml"
	// BackendSQL stores revisions in PostgreSQL ("pgx"), MySQL ("mysql") or
	// SQLite ("sqlite").
	BackendSQL = "sql"
)

//go:embed seed.yaml
var seedYAML []byte

// backend is a started provider plus the Applier that writes back to it.
type backend struct {
	provider webui.HealthSource
	applier  webui.Applier
	closer   func() error
}

func startBackend(ctx context.Context, o Options, store *config.Store[*config.Config], log *slog.Logger) (*backend, error) {
	switch o.Backend {
	case BackendYAML:
		return startYAML(ctx, o, store, log)
	case BackendSQL:
		return startSQL(ctx, o, store, log)
	}
	return nil, fmt.Errorf("console: unknown backend %q (want %q or %q)", o.Backend, BackendYAML, BackendSQL)
}

func startYAML(ctx context.Context, o Options, store *config.Store[*config.Config], log *slog.Logger) (*backend, error) {
	if o.ConfigPath == "" {
		return nil, errors.New("console: ConfigPath is required for the yaml backend")
	}
	if _, err := os.Stat(o.ConfigPath); os.IsNotExist(err) {
		var err error
		if err := os.MkdirAll(filepath.Dir(o.ConfigPath), 0o750); err != nil {
			return nil, fmt.Errorf("console: create config dir: %w", err)
		}
		seed := seedYAML
		if o.SeedPath != "" {
			if seed, err = os.ReadFile(o.SeedPath); err != nil {
				return nil, fmt.Errorf("console: read seed config: %w", err)
			}
		}
		if err := os.WriteFile(o.ConfigPath, seed, 0o600); err != nil {
			return nil, fmt.Errorf("console: seed config: %w", err)
		}
	}
	p := yamlprovider.NewConfig(o.ConfigPath, store, yamlprovider.WithLogger(log))
	if err := p.Start(ctx); err != nil {
		return nil, fmt.Errorf("console: start yaml provider: %w", err)
	}
	return &backend{provider: p, applier: webui.YAMLFileApplier(o.ConfigPath), closer: p.Close}, nil
}

func startSQL(ctx context.Context, o Options, store *config.Store[*config.Config], log *slog.Logger) (*backend, error) {
	if o.SQLDriver == "" || o.SQLDSN == "" {
		return nil, errors.New("console: SQLDriver and SQLDSN are required for the sql backend")
	}
	scrub := func(err error) error { return scrubDSN(err, o.SQLDSN) }
	p, err := sqlprovider.Open(o.SQLDriver, o.SQLDSN, store, sqlprovider.WithLogger(log), sqlprovider.WithInterval(5*time.Second))
	if err != nil {
		return nil, fmt.Errorf("console: open sql provider: %w", scrub(err))
	}
	fail := func(what string, err error) (*backend, error) {
		_ = p.Close()
		return nil, fmt.Errorf("console: %s: %w", what, scrub(err))
	}
	if err := p.Migrate(ctx); err != nil {
		return fail("migrate", err)
	}
	rev, err := p.LatestRevision(ctx)
	if err != nil {
		return fail("latest revision", err)
	}
	if rev == 0 {
		seed, err := config.Parse(seedYAML)
		if err != nil {
			return fail("parse seed", err)
		}
		if _, err := p.Publish(ctx, seed, "console-seed"); err != nil {
			return fail("seed", err)
		}
	}
	if err := p.Start(ctx); err != nil {
		return fail("start sql provider", err)
	}
	apply := webui.ApplierFunc(func(ctx context.Context, cfg *config.Config, _ []byte) error {
		_, err := p.Publish(ctx, cfg, "roaming-console")
		return err
	})
	return &backend{provider: p, applier: apply, closer: p.Close}, nil
}

// scrubDSN guarantees a DSN (which may embed credentials) never reaches logs
// or error output.
func scrubDSN(err error, dsn string) error {
	if err == nil || dsn == "" || !strings.Contains(err.Error(), dsn) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), dsn, "[redacted-dsn]"))
}
