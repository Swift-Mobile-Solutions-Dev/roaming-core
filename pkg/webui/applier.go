package webui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

// Applier persists a validated configuration to the writable backing store
// (YAML file, SQL database, ...). It is called before the in-memory snapshot
// is swapped, so a failure leaves the active configuration untouched.
// A Server without an Applier is read-only (for example when the active
// backend is an HTTP pull provider).
type Applier interface {
	Apply(ctx context.Context, cfg *config.Config, rawYAML []byte) error
}

// ApplierFunc adapts a function to Applier.
type ApplierFunc func(ctx context.Context, cfg *config.Config, rawYAML []byte) error

// Apply implements Applier.
func (f ApplierFunc) Apply(ctx context.Context, cfg *config.Config, raw []byte) error {
	return f(ctx, cfg, raw)
}

// YAMLFileApplier atomically replaces the YAML file at path (write to a
// temporary file in the same directory, fsync, rename).
func YAMLFileApplier(path string) Applier {
	return ApplierFunc(func(_ context.Context, _ *config.Config, raw []byte) error {
		dir := filepath.Dir(path)
		tmp, err := os.CreateTemp(dir, ".roaming-config-*")
		if err != nil {
			return fmt.Errorf("create temp file: %w", err)
		}
		name := tmp.Name()
		cleanup := func() { _ = tmp.Close(); _ = os.Remove(name) }
		if _, err := tmp.Write(raw); err != nil {
			cleanup()
			return fmt.Errorf("write temp file: %w", err)
		}
		if err := tmp.Sync(); err != nil {
			cleanup()
			return fmt.Errorf("sync temp file: %w", err)
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(name)
			return err
		}
		if err := os.Rename(name, path); err != nil {
			_ = os.Remove(name)
			return fmt.Errorf("rename: %w", err)
		}
		return nil
	})
}
