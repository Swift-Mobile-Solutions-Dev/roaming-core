package sqlprovider

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

// ErrNoSnapshot means no snapshot has been published yet.
var ErrNoSnapshot = errors.New("sqlprovider: no published snapshot")

// ErrRevisionNotFound means the requested revision is absent or unpublished.
var ErrRevisionNotFound = errors.New("sqlprovider: revision not found")

// Allowlist row kinds.
const (
	alCIDR       = "cidr"
	alPointCode  = "point_code"
	alRealm      = "realm"
	alIMSIPrefix = "imsi_prefix"
)

func canonical(c *config.Config) ([]byte, error) { return yaml.Marshal(c) }

// Publish validates cfg and stores it as a new revision atomically: rows are
// written unpublished and flipped to published in the same transaction, so a
// reader never observes a partial snapshot. It returns the new revision.
func (p *Provider) Publish(ctx context.Context, cfg *config.Config, author string) (uint64, error) {
	if err := cfg.Validate(); err != nil {
		return 0, fmt.Errorf("sqlprovider: invalid config: %w", err)
	}
	raw, err := canonical(cfg)
	if err != nil {
		return 0, err
	}
	sum := sha256.Sum256(raw)
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, p.wrap("begin publish", err)
	}
	defer func() { _ = tx.Rollback() }()
	exec := func(q string, args ...any) error {
		_, err := tx.ExecContext(ctx, p.dialect.rebind(q), args...)
		return err
	}
	var rev uint64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0)+1 FROM `+tblSnapshots).Scan(&rev); err != nil {
		return 0, p.wrap("allocate revision", err)
	}
	now := time.Now().Unix()
	steps := []func() error{
		func() error {
			return exec(`INSERT INTO `+tblSnapshots+` (version, hash, published, created_at, author) VALUES (?, ?, 0, ?, ?)`,
				rev, hex.EncodeToString(sum[:]), now, author)
		},
	}
	for i, pe := range cfg.Peers {
		steps = append(steps, func() error {
			return exec(`INSERT INTO `+tblPeers+` (snapshot_version, ord, name, address, realm) VALUES (?, ?, ?, ?, ?)`,
				rev, i, pe.Name, pe.Address, pe.Realm)
		})
	}
	for kind, rs := range map[string][]config.Route{"imsi": cfg.Routes.IMSI, "gt": cfg.Routes.GT, "apn": cfg.Routes.APN} {
		for i, r := range rs {
			steps = append(steps, func() error {
				return exec(`INSERT INTO `+tblRoutes+` (snapshot_version, kind, ord, pattern, peer, priority, name) VALUES (?, ?, ?, ?, ?, ?, ?)`,
					rev, kind, i, r.Match, r.Peer, r.Priority, r.Name)
			})
		}
	}
	al := func(kind string, vals []string) {
		for i, v := range vals {
			steps = append(steps, func() error {
				return exec(`INSERT INTO `+tblAllowlists+` (snapshot_version, kind, ord, value) VALUES (?, ?, ?, ?)`, rev, kind, i, v)
			})
		}
	}
	al(alCIDR, cfg.Allowlist.CIDRs)
	pcs := make([]string, len(cfg.Allowlist.PointCodes))
	for i, pc := range cfg.Allowlist.PointCodes {
		pcs[i] = strconv.FormatUint(uint64(pc), 10)
	}
	al(alPointCode, pcs)
	al(alRealm, cfg.Allowlist.Realms)
	al(alIMSIPrefix, cfg.Allowlist.IMSIPrefixes)
	steps = append(steps,
		func() error { return exec(`UPDATE `+tblSnapshots+` SET published = 1 WHERE version = ?`, rev) },
		func() error {
			return exec(`INSERT INTO `+tblAudit+` (ts, actor, action, snapshot_version, detail) VALUES (?, ?, 'publish', ?, ?)`,
				now, author, rev, "hash="+hex.EncodeToString(sum[:8]))
		},
	)
	if p.dialect == Postgres {
		steps = append(steps, func() error { return exec(`SELECT pg_notify('roaming_config', ?)`, strconv.FormatUint(rev, 10)) })
	}
	for _, s := range steps {
		if err := s(); err != nil {
			return 0, p.wrap("publish", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, p.wrap("commit publish", err)
	}
	return rev, nil
}

// LatestRevision returns the newest published revision (0 if none).
func (p *Provider) LatestRevision(ctx context.Context) (uint64, error) {
	var v uint64
	err := p.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM `+tblSnapshots+` WHERE published = 1`).Scan(&v)
	if err != nil {
		return 0, p.wrap("latest revision", err)
	}
	return v, nil
}

// ReadRevision loads one published revision. Published revisions are
// immutable, so reading its child rows is consistent even without a
// serialisable transaction. Malformed row data yields an error, never a
// partial config. The second result is the canonical encoding used for hashing.
func (p *Provider) ReadRevision(ctx context.Context, rev uint64) (*config.Config, []byte, error) {
	var published int
	err := p.db.QueryRowContext(ctx, p.dialect.rebind(`SELECT published FROM `+tblSnapshots+` WHERE version = ?`), rev).Scan(&published)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && published != 1) {
		return nil, nil, ErrRevisionNotFound
	}
	if err != nil {
		return nil, nil, p.wrap("read snapshot", err)
	}
	cfg := &config.Config{}
	if err := p.readPeers(ctx, rev, cfg); err != nil {
		return nil, nil, err
	}
	if err := p.readRoutes(ctx, rev, cfg); err != nil {
		return nil, nil, err
	}
	if err := p.readAllowlists(ctx, rev, cfg); err != nil {
		return nil, nil, err
	}
	raw, err := canonical(cfg)
	if err != nil {
		return nil, nil, err
	}
	return cfg, raw, nil
}

// scanAll runs q and calls scan for each row, always closing the cursor.
func (p *Provider) scanAll(ctx context.Context, what, q string, rev uint64, scan func(*sql.Rows) error) error {
	rows, err := p.db.QueryContext(ctx, p.dialect.rebind(q), rev)
	if err != nil {
		return p.wrap(what, err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return p.wrap(what, err)
		}
	}
	return p.wrap(what, rows.Err())
}

func (p *Provider) readPeers(ctx context.Context, rev uint64, cfg *config.Config) error {
	return p.scanAll(ctx, "read peers", `SELECT name, address, realm FROM `+tblPeers+` WHERE snapshot_version = ? ORDER BY ord`, rev,
		func(r *sql.Rows) error {
			var pe config.Peer
			if err := r.Scan(&pe.Name, &pe.Address, &pe.Realm); err != nil {
				return err
			}
			cfg.Peers = append(cfg.Peers, pe)
			return nil
		})
}

func (p *Provider) readRoutes(ctx context.Context, rev uint64, cfg *config.Config) error {
	return p.scanAll(ctx, "read routes", `SELECT kind, pattern, peer, priority, name FROM `+tblRoutes+` WHERE snapshot_version = ? ORDER BY kind, ord`, rev,
		func(r *sql.Rows) error {
			var kind string
			var rt config.Route
			if err := r.Scan(&kind, &rt.Match, &rt.Peer, &rt.Priority, &rt.Name); err != nil {
				return err
			}
			switch kind {
			case "imsi":
				cfg.Routes.IMSI = append(cfg.Routes.IMSI, rt)
			case "gt":
				cfg.Routes.GT = append(cfg.Routes.GT, rt)
			case "apn":
				cfg.Routes.APN = append(cfg.Routes.APN, rt)
			default:
				return fmt.Errorf("unknown route kind %q", kind)
			}
			return nil
		})
}

func (p *Provider) readAllowlists(ctx context.Context, rev uint64, cfg *config.Config) error {
	return p.scanAll(ctx, "read allowlists", `SELECT kind, value FROM `+tblAllowlists+` WHERE snapshot_version = ? ORDER BY kind, ord`, rev,
		func(r *sql.Rows) error {
			var kind, v string
			if err := r.Scan(&kind, &v); err != nil {
				return err
			}
			a := &cfg.Allowlist
			switch kind {
			case alCIDR:
				a.CIDRs = append(a.CIDRs, v)
			case alRealm:
				a.Realms = append(a.Realms, v)
			case alIMSIPrefix:
				a.IMSIPrefixes = append(a.IMSIPrefixes, v)
			case alPointCode:
				n, err := strconv.ParseUint(v, 10, 32)
				if err != nil {
					return errors.New("invalid point code")
				}
				a.PointCodes = append(a.PointCodes, uint32(n))
			default:
				return fmt.Errorf("unknown allowlist kind %q", kind)
			}
			return nil
		})
}
