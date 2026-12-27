// machine_rotation.go|management/server/mesh/machine_rotation.go|rev 5.0.0
package mesh

import (
	"context"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/jackc/pgx/v5"
)

// Recompute both public commitments on the writer before changing a binding.
// The Management network and peer rows are already locked by bindMachineTx.
func checkRotationBinding(ctx context.Context, tx pgx.Tx, p Credential, r machineRequest, wg string) error {
	var install, signal, proof string
	e := tx.QueryRow(ctx, `SELECT p.installation_id::text,p.signal_key::text,
 encode(sha256(decode(COALESCE(g.attestation_key,x.attestation_key),'hex')),'hex')
 FROM mesh.peer p LEFT JOIN mesh.gateway_member g USING(peer_id,site_id)
 LEFT JOIN mesh.machine_registration x USING(peer_id)
 WHERE p.peer_id=$1::text::uuid AND p.site_id=$2::text::uuid AND p.wireguard_key=$3
 AND ((p.kind='gateway' AND g.gateway_id IS NOT NULL AND g.isolated_at IS NULL)
 OR (p.kind='machine' AND x.machine_id=$4::text::uuid))`, p.PeerID, p.SiteID, wg, p.MachineID).Scan(&install, &signal, &proof)
	if e != nil {
		return dbError(e)
	}
	scope := exchange.Hash(network.Contract, "machine", p.NetworkID, p.AuthorityID, p.SiteID, p.PeerID, p.MachineID, install, wg, signal)
	if scope != r.Scope || proof != r.Proof {
		return ErrConflict
	}
	return nil
}

// The issuer checks the exact commissioned predecessor, unchanged subject,
// scope and proof. Under the network lock, require that same actor's latest
// grant and the immutable local history entry for the generation we replace.
// A lapsed transport cutoff requires a fresh issuer decision. A disabled
// machine or withdrawn grant requires separate authorization to recover.
const rotateMachineSQL = `UPDATE mesh.machine m SET credential_sha256=$5,approval_sha256=$6,
 sequence=$7,cutoff=$8,generation=$9,revocation_floor=m.generation
 WHERE m.machine_id=$1::text::uuid AND m.authority_id=$2::text::uuid AND m.site_id=$3::text::uuid
 AND m.peer_id=$4::text::uuid AND m.enabled AND m.sequence<$7 AND m.generation=$9::bigint-1
 AND m.generation>m.revocation_floor AND m.credential_sha256<>$5 AND $8::timestamptz>clock_timestamp()
 AND EXISTS (SELECT FROM mesh.credential_history h WHERE h.machine_id=m.machine_id
    AND h.generation=m.generation AND h.credential_sha256=m.credential_sha256)
 AND EXISTS (SELECT FROM mesh.network_grant g JOIN mesh.operation o USING(operation_id)
    WHERE g.authority_id=m.authority_id AND g.peer_id=m.peer_id AND g.actor_ref=$10
    AND g.wireguard_key=$11 AND NOT g.terminal AND o.authority_id=m.authority_id
    AND o.actor_ref=g.actor_ref AND o.decision_id=g.generation AND o.resource=m.machine_id
    AND o.action IN ('machine_enroll','machine_connect') AND o.expected_revision=m.generation)`

// Recovery never reissues a grant or moves its deadline. An unrelated,
// superseded or expired receipt cannot authorize access.
func recoverRotation(ctx context.Context, tx pgx.Tx, p Credential, r machineRequest, state machineState, actor, cred, wg, address string, cutoff int64) (network.PeerGrant, error) {
	var original int64
	e := tx.QueryRow(ctx, `SELECT floor(extract(epoch FROM least(m.cutoff,g.cutoff))*1000)::bigint
 FROM mesh.machine m JOIN mesh.network_grant g USING(peer_id,authority_id)
 JOIN mesh.operation o USING(operation_id)
 WHERE m.machine_id=$1::text::uuid AND m.authority_id=$2::text::uuid AND m.site_id=$3::text::uuid
 AND m.peer_id=$4::text::uuid AND m.credential_sha256=$5 AND m.enabled AND m.sequence=$6
 AND m.generation=$7 AND m.revocation_floor<m.generation
 AND g.actor_ref=$8 AND g.wireguard_key=$9 AND NOT g.terminal AND g.generation=$10::text::uuid
 AND o.operation_id=$11::text::uuid AND o.authority_id=m.authority_id AND o.actor_ref=g.actor_ref
 AND o.decision_id=g.generation AND o.resource=m.machine_id AND o.expected_revision=m.generation
 AND o.action='machine_connect' AND o.request_sha256=$12 AND o.proof_sha256=$13
 AND least(m.cutoff,g.cutoff)>clock_timestamp() FOR SHARE OF m,g`,
		p.MachineID, p.AuthorityID, p.SiteID, p.PeerID, cred, state.Sequence, p.Revision,
		actor, wg, state.Decision, p.OperationID, r.Intent, state.Hash).Scan(&original)
	if e != nil {
		return network.PeerGrant{}, dbError(e)
	}
	cutoff = min(cutoff, original)
	if cutoff <= time.Now().UnixMilli() {
		return network.PeerGrant{}, ErrConflict
	}
	return network.PeerGrant{PeerID: p.PeerID, Generation: state.Decision, Address: address, Cutoff: cutoff}, nil
}
