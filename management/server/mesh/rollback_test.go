// rollback_test.go|management/server/mesh/rollback_test.go|rev 5.0.0
package mesh

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"testing"

	"github.com/bitwisexornot/netbranch/management/server/mesh/internal/txguard"
	"github.com/jackc/pgx/v5"
)

type rollbackProbe struct {
	pgx.Tx
	result error
	calls  int
}

func (p *rollbackProbe) Rollback(context.Context) error {
	p.calls++
	return p.result
}

func TestDeferredRollback(t *testing.T) {
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })
	for _, result := range []error{nil, pgx.ErrTxClosed, errors.New("internal connection details")} {
		output.Reset()
		probe := &rollbackProbe{result: result}
		txguard.Rollback(t.Context(), probe)
		warn := result != nil && !errors.Is(result, pgx.ErrTxClosed)
		if probe.calls != 1 || strings.Contains(output.String(), "internal connection details") ||
			strings.Contains(output.String(), "mesh transaction rollback failed") != warn {
			t.Fatal("unexpected rollback call count or diagnostic")
		}
	}
}
