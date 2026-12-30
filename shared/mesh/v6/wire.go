// wire.go|shared/mesh/v6/wire.go|rev 6.0.1

// Package v6 describes authenticated messages inside the Management envelope.
package v6

import (
	"encoding/base64"
	"net/netip"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type Request struct {
	Method, Network, Installation, Operation, Challenge string
	Join, Label, Endpoint, Invitation                   string
	Receipt                                             *Receipt
	TransportKey                                        []byte `json:",omitempty"`
	GatewaySite                                         *int   `json:",omitempty"`
}

type Receipt struct {
	Generation, Serial int64
	Applied            bool
}

type Reply struct {
	Challenge, Operation, Join string
	ReviewURL, DisplayCode     string
	Lease                      *Lease
}

type Peer struct {
	ID, Address, Name, Endpoint string
	Key                         wgtypes.Key
	GatewaySite                 *int `json:",omitempty"`
}

// Transport is delivered only inside an authenticated Sync frame. There
// is intentionally no independent relay password or peer credential file.
type Transport struct {
	Signal, Relay, STUN     string
	VerificationKey, Ticket []byte
}

type Lease struct {
	Session            string
	MTU                int
	Transport          *Transport `json:",omitempty"`
	Network            string
	Generation, Serial int64
	Issued, Expires    time.Time
	RefreshSeconds     int
	Self               Peer
	Peers              []Peer
}

// A nil site means an ordinary endpoint. Never accept a peer-supplied prefix.
func ValidSite(site *int) bool { return site == nil || (*site >= 0 && *site < 255) }
func SameSite(a, b *int) bool  { return a == nil && b == nil || a != nil && b != nil && *a == *b }
func SiteNetwork(site int) netip.Prefix {
	if site < 0 || site >= 255 {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, byte(site), 0}), 24)
}
func ValidEndpoint(value string) bool {
	addr, err := netip.ParseAddrPort(value)
	return err == nil && addr.Port() > 0 && addr.Addr().Is4() && addr.Addr().IsGlobalUnicast() &&
		addr.String() == value && !netip.MustParsePrefix("100.64.0.0/10").Contains(addr.Addr())
}

func ValidInvitation(value, origin string) bool {
	prefix := "NBI1." + base64.RawURLEncoding.EncodeToString([]byte(origin)) + "."
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+43 {
		return false
	}
	encoded := value[len(prefix):]
	b, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return err == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == encoded
}
