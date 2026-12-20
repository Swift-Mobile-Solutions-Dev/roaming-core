// Command roaming-console is the unified management console for gtp-proxy,
// diameter-dra, ss7-stp and smsc: one Web UI and configuration authority, with no
// database required by default.
//
// Secrets are read from the environment, never from flags, so they do not
// appear in process listings:
//
//	ROAMING_CONSOLE_ADMIN_TOKEN, _OPERATOR_TOKEN, _VIEWER_TOKEN  operator bearer tokens (>= 16 bytes)
//	ROAMING_CONSOLE_PULL_TOKENS     "service=token,..." or bare "token" for config-pull clients
//	ROAMING_CONSOLE_DAEMON_TOKEN    bearer token sent to daemon admin endpoints
//	ROAMING_CONSOLE_SQL_DSN         database DSN (sql backend)
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/internal/console"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
)

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	if err := run(); err != nil {
		log.Fatalf("roaming-console: %v", err)
	}
}

// probe performs a single GET and succeeds only on HTTP 200.
func probe(url string) error {
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Get(url)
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
	var o console.Options
	var daemons listFlag
	flag.StringVar(&o.Listen, "listen", "127.0.0.1:8080", "HTTP listen address (UI, API, config-pull, /metrics)")
	flag.StringVar(&o.Backend, "backend", console.BackendYAML, "config store: yaml (no database) or sql")
	flag.StringVar(&o.ConfigPath, "config", "./roaming-config.yaml", "YAML config file (yaml backend; seeded if missing)")
	flag.StringVar(&o.SeedPath, "seed-config", "", "initial YAML copied to -config only when -config does not exist")
	flag.StringVar(&o.SQLDriver, "sql-driver", "", `database driver for the sql backend: "pgx" (PostgreSQL), "mysql" or "sqlite"`)
	flag.StringVar(&o.AuditPath, "audit-log", "", "append audit entries as JSON lines to this file (empty: memory only)")
	flag.Var(&daemons, "daemon", "managed daemon as name=admin-url, repeatable (names: gtp-proxy, diameter-dra, ss7-stp, smsc)")
	oidcIssuer := flag.String("oidc-issuer", "", "enable OIDC bearer-JWT authentication for this issuer")
	oidcAud := flag.String("oidc-audience", "", "expected OIDC audience")
	oidcClaim := flag.String("oidc-role-claim", "roles", "OIDC claim carrying roles/groups")
	oidcRoles := flag.String("oidc-role-map", "", "OIDC claim value to role mapping, e.g. noc=viewer,netops=operator,root=admin")
	insecure := flag.Bool("insecure-allow-remote", false, "with no credentials configured, allow unauthenticated non-loopback clients (demo only)")
	healthcheck := flag.String("healthcheck", "", "probe this URL, exit 0 if it returns 200 (container healthchecks)")
	flag.Parse()
	if *healthcheck != "" {
		return probe(*healthcheck)
	}

	o.SQLDSN = os.Getenv("ROAMING_CONSOLE_SQL_DSN")
	var err error
	if o.Daemons, err = console.ParseDaemons(daemons, os.Getenv("ROAMING_CONSOLE_DAEMON_TOKEN")); err != nil {
		return err
	}
	if o.PullTokens, err = console.ParsePullTokens(os.Getenv("ROAMING_CONSOLE_PULL_TOKENS")); err != nil {
		return err
	}
	if o.Auth, err = buildAuth(*oidcIssuer, *oidcAud, *oidcClaim, *oidcRoles, *insecure); err != nil {
		return err
	}
	o.LogOutput = os.Stderr

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	c, err := console.Start(ctx, o)
	if err != nil {
		return err
	}
	log.Printf("serving on http://%s", c.Addr)
	<-ctx.Done()
	return c.Close()
}

// buildAuth assembles static-token and OIDC authentication. With neither
// configured the console is only reachable from loopback unless
// -insecure-allow-remote is given.
func buildAuth(issuer, aud, claim, roleMap string, insecure bool) (auth.Authenticator, error) {
	var chain []auth.Authenticator
	var tokens []auth.Token
	for _, t := range []struct {
		env  string
		role auth.Role
	}{{"ROAMING_CONSOLE_ADMIN_TOKEN", auth.Admin}, {"ROAMING_CONSOLE_OPERATOR_TOKEN", auth.Operator}, {"ROAMING_CONSOLE_VIEWER_TOKEN", auth.Viewer}} {
		if v := os.Getenv(t.env); v != "" {
			tokens = append(tokens, auth.Token{Value: v, Subject: "token-" + t.role.String(), Role: t.role})
		}
	}
	if len(tokens) > 0 {
		s, err := auth.NewStatic(tokens, nil)
		if err != nil {
			return nil, err
		}
		chain = append(chain, s)
	}
	if issuer != "" {
		rm, err := console.ParseRoleMap(roleMap)
		if err != nil {
			return nil, err
		}
		oidc, err := auth.NewOIDC(auth.OIDCConfig{Issuer: issuer, Audience: aud, RoleClaim: claim, RoleMap: rm})
		if err != nil {
			return nil, err
		}
		chain = append(chain, oidc)
	}
	switch len(chain) {
	case 0:
		return auth.Disabled{AllowRemote: insecure}, nil
	case 1:
		return chain[0], nil
	}
	return auth.Chain(chain...), nil
}
