package sqlprovider_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/sqlprovider"
	_ "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/sqlprovider/drivers"
)

var dbSeq atomic.Int32

func newProv(t *testing.T, opts ...sqlprovider.Option) (*sqlprovider.Provider, *config.Store[*config.Config]) {
	t.Helper()
	st := config.NewStore[*config.Config]()
	dsn := fmt.Sprintf("file:rc%d?mode=memory&cache=shared", dbSeq.Add(1))
	p, err := sqlprovider.Open("sqlite", dsn, st, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p, st
}

func cfg(addr string) *config.Config {
	return &config.Config{
		Peers: []config.Peer{{Name: "hub", Address: addr, Realm: "example.test"}, {Name: "b", Address: "192.0.2.20:3868"}},
		Routes: config.Routes{
			IMSI: []config.Route{{Match: "00101", Peer: "hub", Priority: 1}, {Match: "99999", Peer: "b"}},
			GT:   []config.Route{{Match: "+1555", Peer: "b"}},
			APN:  []config.Route{{Match: "internet.example", Peer: "hub"}},
		},
		Allowlist: config.AllowlistConfig{
			CIDRs: []string{"198.51.100.0/24"}, PointCodes: []uint32{4294967295, 7},
			Realms: []string{"example.test"}, IMSIPrefixes: []string{"00101"},
		},
	}
}

func TestMigrationsIdempotentAndUpgrade(t *testing.T) {
	p, _ := newProv(t)
	ctx := context.Background()
	if err := p.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if v, err := p.SchemaVersion(ctx); err != nil || v != sqlprovider.LatestSchemaVersion() {
		t.Fatalf("version %d err %v", v, err)
	}
}

func TestPublishAndLoadRoundTrip(t *testing.T) {
	p, st := newProv(t, sqlprovider.WithAutoMigrate(true))
	ctx := context.Background()
	if err := p.Start(ctx); err == nil {
		t.Fatal("expected error with no snapshot")
	}
	if p.Health().Healthy {
		t.Fatal("must be unhealthy")
	}
	want := cfg("192.0.2.10:3868")
	rev, err := p.Publish(ctx, want, "tester")
	if err != nil || rev != 1 {
		t.Fatalf("rev=%d err=%v", rev, err)
	}
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	got := st.Load().Value
	if len(got.Peers) != 2 || got.Peers[0] != want.Peers[0] || got.Routes.IMSI[1].Match != "99999" ||
		got.Routes.GT[0].Match != "+1555" || len(got.Allowlist.PointCodes) != 2 || got.Allowlist.PointCodes[0] != 4294967295 {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	if !p.Health().Healthy {
		t.Fatal("expected healthy")
	}
}

func TestSnapshotUpgradeAndPinnedRevision(t *testing.T) {
	p, st := newProv(t)
	ctx := context.Background()
	must(t, p.Migrate(ctx))
	_, err := p.Publish(ctx, cfg("192.0.2.10:3868"), "a")
	must(t, err)
	must(t, p.Reload(ctx))
	v1 := st.Load()
	must(t, p.Reload(ctx)) // same revision: no version bump
	if st.Load() != v1 {
		t.Fatal("unchanged revision republished")
	}
	_, err = p.Publish(ctx, cfg("192.0.2.11:3868"), "b")
	must(t, err)
	must(t, p.Reload(ctx))
	if st.Load().Version != 2 || st.Load().Value.Peers[0].Address != "192.0.2.11:3868" {
		t.Fatal("upgrade not applied")
	}
	old, _, err := p.ReadRevision(ctx, 1)
	if err != nil || old.Peers[0].Address != "192.0.2.10:3868" {
		t.Fatalf("revision 1: %v", err)
	}
	if _, _, err := p.ReadRevision(ctx, 99); !errors.Is(err, sqlprovider.ErrRevisionNotFound) {
		t.Fatalf("want not found, got %v", err)
	}
}

func TestPublishRejectsInvalid(t *testing.T) {
	p, _ := newProv(t)
	must(t, p.Migrate(context.Background()))
	bad := cfg("192.0.2.10:3868")
	bad.Routes.IMSI[0].Peer = "ghost"
	if _, err := p.Publish(context.Background(), bad, "x"); err == nil {
		t.Fatal("expected validation error")
	}
	if rev, _ := p.LatestRevision(context.Background()); rev != 0 {
		t.Fatalf("rev %d", rev)
	}
}

// Corrupt rows in a newly published revision must not replace the LKG.
func TestInvalidRowsKeepLastKnownGood(t *testing.T) {
	p, st := newProv(t)
	ctx := context.Background()
	must(t, p.Migrate(ctx))
	_, err := p.Publish(ctx, cfg("192.0.2.10:3868"), "a")
	must(t, err)
	must(t, p.Reload(ctx))
	good := st.Load()

	rev, err := p.Publish(ctx, cfg("192.0.2.11:3868"), "b")
	must(t, err)
	// Corrupt revision 2 behind the provider's back.
	db := p.DB()
	_, err = db.Exec(`UPDATE roaming_routes SET peer = 'ghost' WHERE snapshot_version = ? AND kind = 'imsi' AND ord = 0`, rev)
	must(t, err)
	if err := p.Reload(ctx); err == nil {
		t.Fatal("expected error")
	}
	if st.Load() != good || p.Health().Healthy || st.Errors() == 0 {
		t.Fatalf("LKG not retained: healthy=%v errs=%d", p.Health().Healthy, st.Errors())
	}
	// Unknown allowlist kind is also rejected.
	_, err = db.Exec(`UPDATE roaming_routes SET peer = 'hub' WHERE snapshot_version = ?`, rev)
	must(t, err)
	_, err = db.Exec(`UPDATE roaming_allowlists SET value = 'abc' WHERE snapshot_version = ? AND kind = 'point_code' AND ord = 0`, rev)
	must(t, err)
	if err := p.Reload(ctx); err == nil || st.Load() != good {
		t.Fatalf("bad point code accepted: %v", err)
	}
	// Fix the row: provider recovers.
	_, err = db.Exec(`UPDATE roaming_allowlists SET value = '5' WHERE snapshot_version = ? AND kind = 'point_code' AND ord = 0`, rev)
	must(t, err)
	must(t, p.Reload(ctx))
	if st.Load().Version != 2 || !p.Health().Healthy {
		t.Fatal("no recovery")
	}
}

func TestDBOutageKeepsLastKnownGood(t *testing.T) {
	p, st := newProv(t)
	ctx := context.Background()
	must(t, p.Migrate(ctx))
	_, err := p.Publish(ctx, cfg("192.0.2.10:3868"), "a")
	must(t, err)
	must(t, p.Reload(ctx))
	good := st.Load()
	must(t, p.DB().Close()) // simulate outage
	if err := p.Reload(ctx); err == nil {
		t.Fatal("expected error")
	}
	if st.Load() != good || p.Health().Healthy || p.Health().ConsecutiveFailures != 1 {
		t.Fatal("LKG/health wrong")
	}
}

func TestBackgroundPollAndNotifier(t *testing.T) {
	ch := make(chan struct{}, 1)
	p, st := newProv(t, sqlprovider.WithInterval(time.Hour), sqlprovider.WithChangeNotifier(ch))
	ctx := context.Background()
	must(t, p.Migrate(ctx))
	_, err := p.Publish(ctx, cfg("192.0.2.10:3868"), "a")
	must(t, err)
	must(t, p.Start(ctx))
	_, err = p.Publish(ctx, cfg("192.0.2.12:3868"), "a")
	must(t, err)
	ch <- struct{}{}
	deadline := time.Now().Add(5 * time.Second)
	for st.Load().Version < 2 {
		if time.Now().After(deadline) {
			t.Fatal("notifier did not trigger reload")
		}
		time.Sleep(10 * time.Millisecond)
	}
	must(t, p.Close())
	must(t, p.Close())
}

func TestDSNSecretsNeverInErrors(t *testing.T) {
	st := config.NewStore[*config.Config]()
	for _, tc := range []struct{ driver, dsn string }{
		{"pgx", "postgres://user:hunter2pw@127.0.0.1:1/db?sslmode=disable&connect_timeout=1"},
		{"mysql", "user:hunter2pw@tcp(127.0.0.1:1)/db?timeout=1s"},
	} {
		p, err := sqlprovider.Open(tc.driver, tc.dsn, st)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		errs := []error{p.Migrate(ctx), p.Reload(ctx)}
		cancel()
		for _, err := range errs {
			if err == nil {
				t.Fatalf("%s: expected connection error", tc.driver)
			}
			if strings.Contains(err.Error(), "hunter2pw") {
				t.Fatalf("%s: credential leaked: %v", tc.driver, err)
			}
		}
		_ = p.Close()
	}
	if _, err := sqlprovider.Open("oracle", "x", st); err == nil {
		t.Fatal("unsupported driver accepted")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
