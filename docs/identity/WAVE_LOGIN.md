<!-- WAVE_LOGIN.md|docs/identity/WAVE_LOGIN.md|rev 5.0.1 -->
# WAVE access and Site Manager in NetBranch 5.0.0

For the current source installer use [Site Manager and browser enrollment](../../management/server/mesh/v6/README.md#use-site-manager) and [agent actions](../../client/internal/meshagent/v6/README.md). The following identity contract applies to version 5 only.

Use [fresh WAVE enrollment](IDENTITY_TRUST.md) first. The installed
`netbranch-mesh` command is an operator tool. It does not sign users into
a VPN. The human, administrator and machine paths use different evidence.

| Operation | Required evidence | Current boundary |
| --- | --- | --- |
| Read or change network configuration | A one-use approval and a fresh signed decision from an enrolled WAVE administrator authority | Browser forms and CLI submission are available. Automatic WAVE sign-in and approval handoff remain unintegrated. |
| Admit a human peer | A WAVE `netbranch-cli` JWT, a matching acknowledged issuance event, authenticated key possession and an active entry site | Server-side verification and grant logic exist. The [attended agent](../../client/internal/meshagent/README.md#connect-an-attended-user) accepts peer-bound grants over its local command channel. |
| Enable a gateway | Signed station evidence and a current WAVE machine grant | The coordinator accepts credential requests. The CSR tool cannot renew grants or run a gateway. |

## Approve a request

Open `/v5/sites` on the exact HTTPS member origin and select **Site inventory**. The page itself exposes
no site inventory. A user who knows the URL cannot administer a site without
WAVE approval. A current platform administrator from **any enrolled, trusted
WAVE authority** can operate across sites. Select the issuer independently
of the target site.

1. Enter the issuing authority UUID and choose **Load sites**. For a change,
   select the site, check its revision, choose the action and use **Review
   request**. The manager generates an operation UUID. A preview checks the
   request shape. It neither reserves addresses nor grants access.
2. Choose **Save approval request**. Check the network, member origin, issuer,
   target, revision, operation ID, action and exact payload. Submit the saved
   request to the approved WAVE workflow. A separate WAVE-side integration
   must issue the [approval file](../../management/server/mesh/README.md#one-use-approvals-and-site-manager).
   If that integration is unavailable, stop. There is no local override.
3. Select the matching **WAVE approval file**. Enrolling another issuer also
   requires its independent approval of the same intent with `join_nonce`.
   Never provide a password, factor, private key, session cookie or CLI JWT.
   Confirm the request and choose **Submit once**.
4. Save the operation ID and result. Reload the current revision before
   another change. Select **Clear session** when done and dispose of local
   approval files. Clearing the page does not revoke the WAVE session.

WAVE checks the current platform role and recent MFA-backed session again
when consuming the approval. A role removed after approval can therefore
block submission. A proof for member A cannot be transferred to member B.
For initial bootstrap the offline installer submits the first approval
before the readers exist. Later administrator actions require a fresh,
acknowledged administrator stream for the selected issuer.

## Submit from a workstation

Use protected absolute paths. The command profile contains the exact member
`origin`, `ca_file`, `ca_sha256`, `intent_file`, `approval_file`, `contract`
and `schema_version`. Add `join_approval_file` only for `site.enroll`. Supply
the intent object itself as JSON, separate from the saved preview envelope.
The workstation needs neither database access nor an issuer signing key.

```sh
netbranch-mesh digest /etc/netbranch/operator/intent.json
netbranch-mesh submit /etc/netbranch/operator/command.toml
```

If a reply is lost, choose **Look up original operation** or prepare an
`operation.status` intent on a healthy member. Use a new operation UUID,
the original operation UUID as the resource, revision zero and an empty
payload. Obtain a new approval. Compare the recorded request digest with
the original before deciding whether any change remains necessary. A
timeout does not establish rollback. Never automatically replay a proof.

## Commission and retire sites

| Stage | Operator action |
| --- | --- |
| Plan | The bootstrap site is already planned. For another site, choose **Plan site**. Keep the generated site ID and slug stable. Set the display label, location, HTTPS entry origin, private zone and resolver pair. |
| Reserve | Reserve disjoint service and client return ranges. Declare existing LAN ranges and exclusions. Both resolvers must be usable addresses within the service range. The database checks overlap when the operation commits. |
| Enroll | Transition the bootstrap site to `enrollment_pending`. For another site, stage its trust and reader profiles on both members, then use **Enroll authority** with both approvals. Synchronize the new feeds. |
| Verify | Register signed gateway evidence while pending. Move to `installed`, establish current WAVE machine grants and verify gateway health. Progress through `verified` to `active`. An HA bootstrap site requires two gateways. Verify the station agent and live traffic independently. |
| Publish | Record each service's destination within the service range, private DNS name, direction, protocol, port and certificate ID. For ordinary OpenSSH use `openssh`, ingress TCP 22 and an empty certificate ID. Configure and verify the actual firewall, DNS and host authentication separately. |
| Retire | Confirm another active WAVE authority can administer the network. Drain the site, withdraw services and resolve device assignments. Enter `pending_isolation`, obtain signed isolation from every gateway, then retire. History and address reservations remain. Removing a package does not isolate a site. |

Suspending a site disables its gateways. **Revoke issuer trust** separately
ends the issuer's streams and grants. Plan recovery with an independent
administrator before either operation. No ordinary Site Manager action
restores revoked issuer trust.

## Human and machine access limits

[Human admission](../../management/server/mesh/grant.go) verifies a short
peer-bound WAVE token against the selected authority's current JWKS. The
token lifetime is at most one hour. A successor must identify the original
approval time, match the peer and predecessor, and have a matching rotation
event. Eight hours from initial authentication is an upper bound. Trust,
feed freshness, session expiry and withdrawal can shorten access. Use `-action renew` on the attended agent with a new approved successor delivered by the sign-in helper.

[Machine admission](../../management/server/mesh/machine.go) requires a signed
station request and a live WAVE decision for the enrolled scope. The station
must renew before its cutoff. A successful CSR, a saved site record or an
HTTPS health check cannot establish forwarding. Before enabling real sites,
verify packet delivery, withdrawal, outage behavior and both failover
directions with the actual clients and gateways.
