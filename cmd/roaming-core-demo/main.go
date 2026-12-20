// Command roaming-core-demo is a standalone demo of roaming-core: Web Config
// GUI, YAML or SQLite config store, dry-run route simulator, audit log and a
// Prometheus /metrics endpoint in one process.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/internal/demo"
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("roaming-core-demo: %v", err)
	}
}

// probe performs a single GET and succeeds only on HTTP 200.
func probe(url string) error {
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: status %d", resp.StatusCode)
	}
	return nil
}

func run() error {
	var o demo.Options
	flag.StringVar(&o.Listen, "listen", "127.0.0.1:8080", "HTTP listen address (GUI, API and /metrics)")
	flag.StringVar(&o.Backend, "backend", demo.BackendYAML, "config store: yaml or sqlite")
	flag.StringVar(&o.DataDir, "data-dir", "./demo-data", "directory for config.yaml or config.db (created and seeded if missing)")
	flag.BoolVar(&o.AllowRemote, "insecure-allow-remote", false, "with no token, allow unauthenticated non-loopback clients (demo containers only)")
	healthcheck := flag.String("healthcheck", "", "probe this URL, exit 0 if it returns 200 (container healthchecks)")
	flag.Parse()
	if *healthcheck != "" {
		return probe(*healthcheck)
	}
	// The token is read from the environment so it never appears in process listings.
	o.Token = os.Getenv("DEMO_ADMIN_TOKEN")
	o.LogOutput = os.Stderr

	if err := os.MkdirAll(o.DataDir, 0o750); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	d, err := demo.Start(ctx, o)
	if err != nil {
		return err
	}
	log.Printf("serving GUI and /metrics on http://%s", d.Addr)
	<-ctx.Done()
	return d.Close()
}
