package sqlprovider

import (
	"context"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	_ "modernc.org/sqlite"
)

func TestSchemaUpgradeFromV1(t *testing.T) {
	p, err := Open("sqlite", "file:upg?mode=memory&cache=shared", config.NewStore[*config.Config]())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	ctx := context.Background()
	if err := p.migrateTo(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if v, _ := p.SchemaVersion(ctx); v != 1 {
		t.Fatalf("version %d", v)
	}
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if v, _ := p.SchemaVersion(ctx); v != LatestSchemaVersion() {
		t.Fatalf("version %d", v)
	}
}

func TestRebind(t *testing.T) {
	if got := Postgres.rebind("a=? AND b=?"); got != "a=$1 AND b=$2" {
		t.Fatal(got)
	}
	if got := MySQL.rebind("a=?"); got != "a=?" {
		t.Fatal(got)
	}
}
