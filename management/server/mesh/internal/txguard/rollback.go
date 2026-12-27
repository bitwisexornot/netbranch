// rollback.go|management/server/mesh/internal/txguard/rollback.go|rev 5.0.0

// Package txguard handles deferred cleanup for coordinator and reader transactions.
package txguard

import (
	"context"
	"errors"
	"log"

	"github.com/jackc/pgx/v5"
)

// Rollback preserves the original operation result, including an uncertain
// commit. A completed transaction normally reports ErrTxClosed.
func Rollback(ctx context.Context, tx pgx.Tx) {
	if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
		log.Print("mesh transaction rollback failed")
	}
}
