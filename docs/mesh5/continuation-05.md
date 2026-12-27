<!-- continuation-05.md|docs/mesh5/continuation-05.md|rev 5.0.0 -->

# Revision 05 engineering record

The [catalog](acceptance.json) records **19 of 24 isolated criteria
passed**. This revision closed Q02, Q03, Q05, Q07, Q08, Q09, Q10, Q12, Q14. The [reduced measurements](results-05.json)
describe the tests used for those decisions. [Checkpoint 04](continuation-04.md)
retains the prior ten results. A remaining engineering criterion keeps both
changes in draft. Field deployment and physical equipment are outside
these criteria.

## Startup and withdrawal

A first cold boot stopped before the station could initialize. Unbound
depended on a directory created by the later station unit. Commissioning
now provisions the runtime directory through tmpfiles before Unbound,
keeps the permanent private-zone guard, and cleans up the changing
fragment when the station stops. A fresh installation booted a second
kernel with the same installation identity. Before either entry answered
there was no map or tunnel and private lookup returned NXDOMAIN.
Reconnection changed the boot, session and grant.

Both coordinator entries carried forwarded service and return datagrams
and three TCP streams. An IPv4 DF datagram passed at 1,380 bytes, and
1,381 was refused. Simultaneous entry loss preserved traffic only through
the signed lease. Kernel filtering enforced the deadline with the
station paused. Separate observations confirmed private name and packet
withdrawal after expiry, state storage exhaustion and revocation.

The isolated reader restored 33 records in two pages. Lost and corrupted
second pages and an absent checkpoint left the old cursor intact and
exposed zero partial rows. A healthy read recovered exactly one new row
each time. The fifth interruption used a replacement TLS leaf that had
already expired. The measurement includes the two packet probes and
private DNS check.

| Condition | Prior receipt | Seconds elapsed | Lease seconds left |
|---|---:|---:|---:|
| lost | 1 | 2.085 | 8.685 |
| digest | 2 | 1.844 | 9.221 |
| missing-checkpoint | 3 | 2.219 | 9.671 |
| peer-withdrawn | 4 | 2.841 | 8.182 |
| expired-replacement | 1 | 2.334 | 9.700 |

The station used a synthetic decision service with 15-second test leases.
The recovery selector still chooses a new 5–10 second delay after both
entries fail. The product's two-second window was unchanged. A virtual
sweep of 1,000 millisecond offsets left 751–1,750 ms after rounding and
the 250 ms reserve. At a simulated cost of one second, 250 offsets had
no usable time left. These measurements establish cutoff behavior.
They cannot establish two-second end-to-end startup.

## Transport

Concurrent pair requests now share a live lease. Negotiation checks the
assignment, challenge, keys and permitted endpoint network. Sixteen
concurrent requests started one pair. The same two TCP connections
carried 12 records and bidirectional UDP across the following six stages.
The counters below count encrypted datagrams at the two test relay
peers in each direction.

| Stage | Relay A | Relay B |
|---|---|---|
| initial-relay | 3 / 3 | 0 / 0 |
| negotiated-direct | 3 / 3 | 0 / 0 |
| signal-loss | 3 / 3 | 0 / 0 |
| udp-loss-fallback | 5 / 5 | 0 / 0 |
| relay-loss-reconciled | 5 / 5 | 2 / 2 |
| direct-restored | 5 / 5 | 2 / 2 |

The trial used kernel WireGuard, isolated namespaces, TLS Signal
sessions and test peers implementing the relay framing. Removing Signal
did not interrupt a direct link. Losing the first relay after blocking
the direct underlay required recovery through the second. A separate
Signal session restored direct service. A stale answer and retired lease
were refused. The database and Redis promotions were covered by prior
installed tests. This profile controls switching in the harness. Fully
automatic installed switching remains separate work.

## Provisioning, identities and clients

Two fresh databases rejected unrelated namespaces. An event installation
record survived process exit without a management write. Contract,
schema, action, identifier and changed-intent controls preserved that
row version. Two apply calls resumed the original request and left one
installation. Five operations matched the independent audit projection
after PostgreSQL restart. Native machine admission used generated reviewer
identities for this fixture alone.

A standalone guest contained no paired package. Two accounts exercised
link loss, private lookup containment and an interrupted write. Recovery
found one receipt for one write. A competing later revision survived.
Direct and relayed WireGuard each delivered both Audio probes, an
authorized transcript, rejection of a foreign session and 9,600 decoded
frames. The local audit spool retained 14 events and replayed its first
entry without a receipt. Two fixture connections ended with broken
pipes and Qt logged thirteen reads on closed replies. All content
and receipt checks passed.

## Cross-site administration and retirement

Two installed coordinator names accepted changes from two independent
WAVE issuers. The sites used separate databases in one disposable
PostgreSQL cluster, different service logins and distinct keys. Each
issuer authorized work at the other site through both A and B. The
joining site approved its own enrollment. Ordinary and scoped identities
failed. Stopping the second administrative listener left the outcome of
one request unknown to the client. Receipt reconciliation found no
commit for it. The first issuer could still change the second site.
Demoting the surviving administrator prevented a preapproved change.

The Site Manager assets and HTTPS preview path accepted 12 valid requests
and rejected 12 invalid or foreign requests across both names. The
approved CLI workflow retired a separate staged site through draining
and isolation. Two reserved prefixes remained retired and a later rename
failed. After the cache and PostgreSQL restart checks, 16 operations
matched 16 separate audit records with four reconciled streams. The
18 consumed approvals include a second issuer for enrollment and a
decision for the refused rename. These tests cover preview and API
behavior. They do not automate a browser or change an active firewall.

## Machine rotation

The installed agent selects a new credential UUID and increments the
revision, then sends a connection request. The old coordinator only
recognized the original binding. The site owner can now commission one
successor for an existing credential. The new request requires the same
issuer, installation, subject, key proof and scope and the next revision.
With a fresh approval, the issuing database retires the predecessor and
enrolls its successor atomically. Failure during insertion restores the
predecessor. The restricted certificate login refused five substitutions
and independent enrollment of the staged successor.

The coordinator serializes the update with existing network operations.
It checks the previous history entry, current actor, peer, attestation
and issuer sequence. It advances the revocation floor, writes history,
replaces the grant and records the receipt in the same transaction.
Recovering an exact live decision cannot extend the original cutoff.
Gateway verification remains attached to the previous generation until
renewed. The writer test exercised 14 refusals and verified four receipts,
two credential history entries and one nonterminal grant before rolling
back. The issuer, writer and endpoint were tested separately. No full
issuer-to-agent rotation is claimed.

## Build and package coverage

The coordinator and agent packages initially lacked byte-for-byte copies
of the selected module notices. The builder now checks module versions
and hashes against the local pin lists and archive contents. The final
three Debian payloads matched 178 payload entries and ten control entries.
The coordinator carried 18 selected documents and the agent carried 26,
covering 33 distinct paths across 25 linked modules. The optional login
package also stages four module documents and two Go distribution
notices. The source and package inventories do not establish full native
link provenance or a licensing verdict.

## Remaining work

- **Q01** — Complete clean full-project builds in independent roots, with optional integration off and on, and reconcile remaining native, static, plugin and distribution dependencies.
- **Q13** — Bind the installed agent, actual site issuer, reader, issuance and withdrawal to one identified grant in the same fresh installation.
- **Q16** — Drive the browser through credential rotation and a live gateway firewall change, rollback and ordinary SSH authorization. Verify isolation of an activated site.
- **Q20** — Stage and start the mobile, device manager and fleet roles. Reconcile their credentials, files, package removal and retired surfaces.
- **Q24** — Close the remaining engineering cases and reconcile the final source, artifacts, evidence and both draft heads.
