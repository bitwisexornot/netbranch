// maintain_test.go|client/internal/portal/maintain_test.go|rev 4.3.0
package portal

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestExtensionHandleBinding(t *testing.T) {
	site := &Site{config: profile{ManagementOrigin: "https://management.example"}}
	now := time.Now().Truncate(time.Second)
	peer := strings.Repeat("1", 64)
	x := Extension{Management: site.config.ManagementOrigin, Handle: NewHandoff(true, now.Add(time.Minute), peer),
		Submit: func(context.Context, string) (time.Time, error) {
			t.Fatal("unexpected submission")
			return time.Time{}, nil
		}}
	if end, err := x.check(now, site, peer); err != nil || !end.Equal(now.Add(time.Minute)) {
		t.Fatal("valid extension refused", err)
	}
	for _, bad := range []Extension{
		{Management: x.Management, Handle: x.Handle},
		{Management: "https://other.example", Handle: x.Handle, Submit: x.Submit},
		{Management: x.Management, Handle: NewHandoff(false, now.Add(time.Minute), peer), Submit: x.Submit},
		{Management: x.Management, Handle: NewHandoff(true, now.Add(time.Minute), strings.Repeat("2", 64)), Submit: x.Submit},
		{Management: x.Management, Handle: NewHandoff(true, now, peer), Submit: x.Submit},
		{Management: x.Management, Handle: "invalid", Submit: x.Submit},
	} {
		if _, err := bad.check(now, site, peer); err != ErrStale {
			t.Fatal("unbound operation accepted")
		}
	}
}
