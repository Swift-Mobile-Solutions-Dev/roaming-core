package sqlprovider

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Dialect selects SQL flavour differences (placeholders, auto-increment).
type Dialect int

// Supported dialects.
const (
	SQLite Dialect = iota
	Postgres
	MySQL
)

// DialectForDriver maps a database/sql driver name to a Dialect.
func DialectForDriver(name string) (Dialect, bool) {
	switch name {
	case "sqlite", "sqlite3":
		return SQLite, true
	case "pgx", "postgres":
		return Postgres, true
	case "mysql":
		return MySQL, true
	}
	return 0, false
}

// rebind converts '?' placeholders to $n for PostgreSQL.
func (d Dialect) rebind(q string) string {
	if d != Postgres {
		return q
	}
	var b strings.Builder
	n := 0
	for _, r := range q {
		if r == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (d Dialect) autoID() string {
	switch d {
	case Postgres:
		return "BIGSERIAL PRIMARY KEY"
	case MySQL:
		return "BIGINT AUTO_INCREMENT PRIMARY KEY"
	}
	return "INTEGER PRIMARY KEY AUTOINCREMENT"
}

// Table names.
const (
	tblMigrations = "roaming_schema_migrations"
	tblSnapshots  = "roaming_config_snapshots"
	tblPeers      = "roaming_peers"
	tblRoutes     = "roaming_routes"
	tblAllowlists = "roaming_allowlists"
	tblAudit      = "roaming_audit_log"
)

type migration struct {
	version int
	stmts   func(Dialect) []string
}

// migrations is append-only. Never edit an released entry; add a new version.
var migrations = []migration{
	{1, func(d Dialect) []string {
		return []string{
			`CREATE TABLE IF NOT EXISTS ` + tblSnapshots + ` (
				version BIGINT NOT NULL PRIMARY KEY,
				hash VARCHAR(64) NOT NULL,
				published SMALLINT NOT NULL DEFAULT 0,
				created_at BIGINT NOT NULL,
				author VARCHAR(128) NOT NULL DEFAULT ''
			)`,
			`CREATE TABLE IF NOT EXISTS ` + tblPeers + ` (
				snapshot_version BIGINT NOT NULL,
				ord INTEGER NOT NULL,
				name VARCHAR(255) NOT NULL,
				address VARCHAR(255) NOT NULL,
				realm VARCHAR(255) NOT NULL DEFAULT '',
				PRIMARY KEY (snapshot_version, ord)
			)`,
			`CREATE TABLE IF NOT EXISTS ` + tblRoutes + ` (
				snapshot_version BIGINT NOT NULL,
				kind VARCHAR(16) NOT NULL,
				ord INTEGER NOT NULL,
				pattern VARCHAR(255) NOT NULL,
				peer VARCHAR(255) NOT NULL,
				priority INTEGER NOT NULL DEFAULT 0,
				name VARCHAR(255) NOT NULL DEFAULT '',
				PRIMARY KEY (snapshot_version, kind, ord)
			)`,
			`CREATE TABLE IF NOT EXISTS ` + tblAllowlists + ` (
				snapshot_version BIGINT NOT NULL,
				kind VARCHAR(16) NOT NULL,
				ord INTEGER NOT NULL,
				value VARCHAR(255) NOT NULL,
				PRIMARY KEY (snapshot_version, kind, ord)
			)`,
			`CREATE TABLE IF NOT EXISTS ` + tblAudit + ` (
				id ` + d.autoID() + `,
				ts BIGINT NOT NULL,
				actor VARCHAR(128) NOT NULL DEFAULT '',
				action VARCHAR(64) NOT NULL,
				snapshot_version BIGINT NOT NULL DEFAULT 0,
				detail VARCHAR(1024) NOT NULL DEFAULT ''
			)`,
		}
	}},
	{2, func(Dialect) []string {
		return []string{
			`CREATE INDEX idx_roaming_audit_ts ON ` + tblAudit + ` (ts)`,
			`CREATE INDEX idx_roaming_snapshots_pub ON ` + tblSnapshots + ` (published, version)`,
		}
	}},
}

// LatestSchemaVersion is the newest migration version this package knows.
func LatestSchemaVersion() int { return migrations[len(migrations)-1].version }

// Migrate applies pending schema migrations. It is idempotent: applied
// versions are recorded in roaming_schema_migrations and skipped.
func (p *Provider) Migrate(ctx context.Context) error {
	return p.migrateTo(ctx, LatestSchemaVersion())
}

func (p *Provider) migrateTo(ctx context.Context, target int) error {
	if _, err := p.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+tblMigrations+` (
		version INTEGER NOT NULL PRIMARY KEY,
		applied_at BIGINT NOT NULL
	)`); err != nil {
		return p.wrap("create migrations table", err)
	}
	var cur int
	if err := p.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM `+tblMigrations).Scan(&cur); err != nil {
		return p.wrap("read schema version", err)
	}
	for _, m := range migrations {
		if m.version <= cur || m.version > target {
			continue
		}
		tx, err := p.db.BeginTx(ctx, nil)
		if err != nil {
			return p.wrap("begin migration", err)
		}
		for _, s := range m.stmts(p.dialect) {
			if _, err := tx.ExecContext(ctx, s); err != nil {
				_ = tx.Rollback()
				return p.wrap(fmt.Sprintf("migration %d", m.version), err)
			}
		}
		if _, err := tx.ExecContext(ctx, p.dialect.rebind(`INSERT INTO `+tblMigrations+` (version, applied_at) VALUES (?, ?)`),
			m.version, time.Now().Unix()); err != nil {
			_ = tx.Rollback()
			return p.wrap(fmt.Sprintf("record migration %d", m.version), err)
		}
		if err := tx.Commit(); err != nil {
			return p.wrap(fmt.Sprintf("commit migration %d", m.version), err)
		}
	}
	return nil
}

// SchemaVersion returns the highest applied migration (0 if none).
func (p *Provider) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	if err := p.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM `+tblMigrations).Scan(&v); err != nil {
		return 0, p.wrap("read schema version", err)
	}
	return v, nil
}
