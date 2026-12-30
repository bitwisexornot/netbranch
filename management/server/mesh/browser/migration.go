// migration.go|management/server/mesh/browser/migration.go|rev 4.0.0
package browser

import _ "embed"

//go:embed 001_pending.sql
var pendingSchema string

// PendingSchema returns migration SQL for the dedicated database owner.
// Application request handlers never apply it automatically.
func PendingSchema() string { return pendingSchema }
