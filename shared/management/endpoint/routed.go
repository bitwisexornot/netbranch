// routed.go|shared/management/endpoint/routed.go|rev 5.0.0

package endpoint

import (
	"bytes"
	"crypto/rand"
	"time"

	"github.com/bitwisexornot/netbranch/shared/management/networkmap/routed"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/bitwisexornot/netbranch/shared/mesh"
	pb "google.golang.org/protobuf/proto"
)

const RoutedVersion = mesh.SchemaVersion

func RoutedHello(h *rpc.EndpointHello) bool {
	return h.GetVersion() == RoutedVersion && ValidDigest(h.Connection) && ValidDigest(h.Boot) && len(h.ProtoReflect().GetUnknown()) == 0
}

// IssueRouted must be called on a peer-authenticated stream. The recipient
// is the authenticated channel key, not a value from an enrollment request.
func IssueRouted(h *rpc.EndpointHello, recipient string, p mesh.Plan, sequence, epoch, cursor uint64, now time.Time) (*rpc.NetworkMap, *rpc.EndpointFrame, error) {
	if !RoutedHello(h) || p.Subject.Key != recipient || p.Issued > now.Unix() || p.Deadline <= now.Unix() || sequence == 0 || epoch == 0 || cursor == 0 {
		return nil, nil, ErrPolicy
	}
	m, grants, err := routed.Build(p)
	if err != nil {
		return nil, nil, err
	}
	f := &rpc.EndpointFrame{Hello: pb.Clone(h).(*rpc.EndpointHello), Challenge: make([]byte, 32), Sequence: sequence, Serial: p.Serial,
		MapDigest: Digest(m), Cursor: cursor, Epoch: epoch, Deadline: p.Deadline, Grants: grants, Recipient: recipient}
	if _, err := rand.Read(f.Challenge); err != nil || !ValidDigest(f.MapDigest) {
		return nil, nil, ErrPolicy
	}
	return m, f, nil
}

// Binding is pinned from commissioning and the authenticated login, before
// receiving a map. Generation, serial and authority floors survive reconnect.
type Binding struct {
	NetworkID, SiteID, SubjectID, Key string
	Role                              mesh.Role
	Generation, Serial, Epoch, Cursor uint64
	GrantUntil                        time.Time
}

// CheckRouted validates a full v5 frame before staging any system changes.
// Each refresh uses a new serial because the authenticated plan's expiry
// changes. A reconnect must fetch a fresh serial beyond the retained floor.
func (b Binding) CheckRouted(h *rpc.EndpointHello, prior, f *rpc.EndpointFrame, m *rpc.NetworkMap, now time.Time) (mesh.Plan, error) {
	if !RoutedHello(h) || f == nil || !pb.Equal(h, f.Hello) || f.Recipient != b.Key ||
		len(f.ProtoReflect().GetUnknown()) != 0 || f.Cursor == 0 || f.Epoch == 0 || f.Epoch < b.Epoch || f.Cursor < b.Cursor ||
		f.Serial <= b.Serial || !ValidDigest(f.Challenge) || !ValidDigest(f.MapDigest) || !bytes.Equal(f.MapDigest, Digest(m)) ||
		f.Deadline <= now.Unix() || f.Deadline > b.GrantUntil.Unix() {
		return mesh.Plan{}, ErrPolicy
	}
	if prior == nil {
		if f.Sequence != 1 {
			return mesh.Plan{}, ErrPolicy
		}
	} else if !pb.Equal(prior.Hello, h) || f.Sequence == 0 || f.Sequence != prior.Sequence+1 || f.Serial <= prior.Serial ||
		f.Epoch < prior.Epoch || f.Cursor < prior.Cursor || bytes.Equal(prior.Challenge, f.Challenge) {
		return mesh.Plan{}, ErrPolicy
	}
	plan, grants, err := routed.Verify(m, b.Key)
	if err != nil || plan.NetworkID != b.NetworkID || plan.Generation < b.Generation || plan.Subject.SiteID != b.SiteID ||
		plan.Subject.ID != b.SubjectID || plan.Role != b.Role || plan.Issued > now.Unix() || plan.Deadline != f.Deadline ||
		plan.Serial != f.Serial || len(f.Grants) != len(grants) {
		return mesh.Plan{}, ErrPolicy
	}
	for i, g := range grants {
		if !pb.Equal(g, f.Grants[i]) {
			return mesh.Plan{}, ErrPolicy
		}
	}
	return plan, nil
}

// MatchesReceipt is the check before advancing a durable applied serial.
// Correlate with the outstanding challenge on the authenticated peer stream.
func MatchesReceipt(f *rpc.EndpointFrame, r *rpc.EndpointReceipt, recipient string, now time.Time) bool {
	return f != nil && r != nil && RoutedHello(f.Hello) && f.Recipient == recipient && now.Unix() < f.Deadline &&
		ValidDigest(f.MapDigest) && ValidDigest(f.Challenge) && len(r.ProtoReflect().GetUnknown()) == 0 &&
		bytes.Equal(f.Challenge, r.Challenge) && bytes.Equal(f.MapDigest, r.InstalledMap) && bytes.Equal(Digest(f), r.FrameDigest)
}
