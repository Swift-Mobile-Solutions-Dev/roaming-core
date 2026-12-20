// Package drivers registers the pure-Go database/sql drivers supported by
// sqlprovider ("pgx", "mysql" and "sqlite"). All are CGO-free, so
// CGO_ENABLED=0 builds keep working. Import it for side effects:
//
//	import _ "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/sqlprovider/drivers"
package drivers

import (
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)
