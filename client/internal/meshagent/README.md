<!-- README.md|client/internal/meshagent/README.md|rev 5.0.0 -->

# Linux Mesh Agent

See [direct IPv4 enrollment](v6/README.md) for the version 6 agent. The station and attended workflows below use the schema 5 protocol.

The `netbranch-mesh-agent` binary runs one role per host. A station forwards only when elected. An attended client belongs to one Linux UID and needs a peer-bound WAVE login. A machine client proves its own registered key. Both clients use the selected site's gateway for service routes. The profile fixes the entry site independently of the WAVE issuer. Switching the coordinator from A to B changes neither.

Use Linux kernel WireGuard, nftables with timed sets, an accurate clock, the standard three IPv4 routing rules, a dedicated Unbound resolver and root-owned paths. A station also needs IPv4 forwarding, a reachable UDP port and return routes from its private service LAN. The agent does not alter global forwarding or the LAN routers. The platform installer covers the resolver, firewall and systemd setup.

## Source map

The Linux files here implement the role state machine (`agent_linux.go`),
profile and checkpoint handling (`profile_linux.go`), local commands
(`control_linux.go`), workstation session checks (`attended_linux.go`),
station evidence (`attest_linux.go`) and continuity (`continuity_linux.go`).
The `testdata/` tree supplies isolated test inputs. Keep signing and
enrollment state outside this repository.

## Initialize the endpoint

Pick the role before creating keys. For a station, run these as root on the destination.

```sh
/usr/bin/netbranch-mesh-agent -config /etc/netbranch/station-agent.toml -action init
/usr/bin/netbranch-mesh-agent -config /etc/netbranch/station-agent.toml -action public
```

The first command uses the filename to select the role. It refuses an occupied state directory. It creates a local WireGuard key, a distinct Ed25519 Signal seed and installation UUIDv4. Unattended roles also get a separate attestation key and generated peer and machine IDs. A station gets a gateway ID. The second command reprints only the public registration material. Keep `identity.toml` and `checkpoint.toml` together in `/var/lib/netbranch/<role>/` with root-only permissions. Do not copy these files to another endpoint, reset the checkpoint or reuse an interrupted enrollment.

## Provision the protected profile

Replace the example identifiers, names, addresses and key with commissioned values. The CA file anchors both coordinator TLS names. The management key is the standard padded Base64 encoding of the coordinator's 32-byte Ed25519 public key. The two origins use distinct hostnames. A single coordinator uses `ha = false` and a one-element list.

```toml
# station-agent.toml|/etc/netbranch/station-agent.toml|rev 5.0.0
contract = "netbranch-5.0"
schema_version = 5
role = "station-agent"
location_label = "Chicago"
network_id = "10000000-0000-4000-8000-000000000001"
cluster_id = "10000000-0000-4000-8000-000000000002"
authority_id = "10000000-0000-4000-8000-000000000003"
site_id = "10000000-0000-4000-8000-000000000004"
interface = "nb5station"
ha = true
origins = ["https://central-a.example.org", "https://central-b.example.org"]
ca_file = "/etc/netbranch/coordinator-ca.pem"
management_key = "<commissioned-ed25519-public-key>"
credential_id = "10000000-0000-8000-8000-000000000005"
subject = "10000000-0000-8000-8000-000000000006"
revision = 1
```

| Profile | Role-specific fields |
| --- | --- |
| `station-agent.toml` | Use the WAVE machine credential ID, subject and credential revision shown above. |
| `machine-client.toml` | Set `role = "machine-client"` and a dedicated interface such as `nb5machine`. Supply that machine's WAVE credential fields. |
| `human-client.toml` | Set `role = "human-client"` and an interface such as `nb5user`. Remove `credential_id`, `subject` and `revision`. Add the actual local `operator_uid`, for example `operator_uid = 1000`. |

An attended profile may additionally record both `login_origin` and `entry_origin` as commissioned HTTPS origins. Use the first to identify the issuing sign-in service and the second to identify the selected station. They are display pins for review. The agent accepts no redirect or arbitrary issuer from a login token.

Use mode 0600 or 0400 for the root-owned TOML. Every ancestor must be root-owned and protected against group and other writes. Interface names begin with `nb` and use up to 15 lowercase letters, digits or internal hyphens. The initial binding persists the network, cluster, issuer, entry site, interface and UID. A different assignment requires deliberate reprovisioning.

| Optional field | Default | Accepted values |
| --- | --- | --- |
| `mtu` | 1380 | 1280–9000 |
| `gateway_port` | 51820 | 1–65535, consistent at every endpoint. Only stations bind the fixed port. |
| `attempt_ms` | 5000 for human clients, 2000 otherwise | 100–5000 per coordinator attempt |
| `refresh_ms` | 4000 | 250–8000, additionally capped at half the remaining installation window with up to 10% early jitter |

## Register unattended roles

After staging the profile, sign the approved allocation on the device. Provide a protected TOML request on standard input. Its revision is the site's current expected revision, separate from the credential revision. Use the digest of actual verification evidence. The operation ID defaults to a freshly generated UUIDv4.

```toml
# registration.toml|/root/registration.toml|rev 5.0.0
action = "gateway.register"
revision = 3
overlay_address = "100.90.0.8"
public_address = "192.0.2.8"
arm = "A"
fault_domain = "Chicago rack 1"
evidence_sha256 = "<64 lowercase hexadecimal digits>"
```

```sh
/usr/bin/netbranch-mesh-agent -config /etc/netbranch/station-agent.toml -action attest < /root/registration.toml
```

Import the resulting signed intent unchanged into Site Manager. Select the matching site, action, revision and a WAVE administrative issuer, then approve within 60 seconds. Save its operation ID for outcome lookup. The station key can also sign `gateway.verify` and `gateway.isolate` for an approved transition. For a machine use `machine.register`, take its address from the site's return range and omit the public address, arm and fault domain. The installer must independently commission the WAVE credential against this endpoint. A signature alone cannot activate forwarding.

Start the corresponding `netbranch-<role>.service`. The first unattended request asks WAVE for enrollment. Each subsequent grant requires a fresh machine decision. Station registration, machine enrollment, gateway verification and site activation are separate operations. An accepted installation acknowledgment renews gateway liveness. A lapsed health window requires fresh administrative verification. Use `-action connect` after correcting a denial. For an ambiguous first enrollment, check the recorded operation with the coordinator. After the original 30-second proof and a five-second margin expire, `-action recover` requests a new connection against the registered machine. It will never submit another enrollment.

The fresh-install checkpoint binds the credential ID and subject to the
attempted revision before a machine proof leaves the device. Keep that
profile intact while an operation is unresolved. Once enrolled, apply a
coordinator-approved replacement credential with a **higher** revision and
restart the same installation. A failed attempt still pins the attempted
revision. Roll forward with a corrected approval instead of restoring an
older profile. This does not rotate the WireGuard or attestation keys.
A machine reconnect must return a new decision for the same peer and
address. After a successor grant arrives, losing the subsequent map
withdraws the predecessor even if its former deadline is still ahead.

## Connect an attended user

The configured Linux user runs the CLI. The service checks Unix peer credentials and the CLI verifies that the daemon runs as root. The CLI cannot read private keys or the service profile. Root can inspect status. Use a terminal in the active local logind session. The system D-Bus, logind and its delay inhibitor for sleep must be available. Login, renewal and reconnect require the same unlocked local session. Remote shells, background tasks and user services without a corresponding caller session cannot authorize a connection. Disconnected status, pin review, stations and machines have no interactive session requirement.

First review the authorized issuer and entry site. Check `authority_id`, `site_id`, location, network, public origins and the peer, coordinator and CA fingerprints against the approved installation. For a confirmed login, replace the placeholder with the exact `pins.confirm_sha256` from that review. You can also pass `-confirm` on renewal and reconnect. A mismatched digest stops the operation before any external submission. Omitting it preserves the explicit token-input workflow. The site assignment itself stays fixed until reprovisioning.

```sh
/usr/bin/netbranch-mesh-agent -config /etc/netbranch/human-client.toml -action pins
/usr/bin/netbranch-mesh-agent -config /etc/netbranch/human-client.toml -action login -confirm '<reviewed digest>' <&3
/usr/bin/netbranch-mesh-agent -config /etc/netbranch/human-client.toml -action status
/usr/bin/netbranch-mesh-agent -config /etc/netbranch/human-client.toml -action renew <&3
/usr/bin/netbranch-mesh-agent -config /etc/netbranch/human-client.toml -action disconnect
/usr/bin/netbranch-mesh-agent -config /etc/netbranch/human-client.toml -action connect
/usr/bin/netbranch-mesh-agent -config /etc/netbranch/human-client.toml -action logout
```

For each login or renewal, connect file descriptor 3 to a fresh one-use pipe from the approved attended sign-in helper. Request the `netbranch-cli` audience with the exact `peer_sha256` from status. Standard input accepts one compact JWT up to 7168 bytes with optional final LF. Terminal input is refused. Keep the JWT out of arguments, environment, shell history and files. The service never accepts passwords or factors. Renewal needs the issuer's approved successor grant. The CLI does not implement the issuer's interactive browser flow.

The attended helper checks `grant_sha256`, the lowercase SHA-256 of the canonical JWT ID, after login and every renewal. For a conditional renewal, reconnect or logout supply both `-confirm` and `-if-grant <grant_sha256>`. The service compares the current grant on the same loop that applies the command. A stale helper cannot withdraw a replacement session, even if both grants expire at the same instant. A definitive renewal denial closes the local route. A grant fingerprint is an identifier only. Never pass a bearer as a command argument.

Disconnect removes transport while preserving a current grant in that daemon session. Connect requests a fresh map. Logout first disconnects locally and then withdraws the network grant at Management. An unconfirmed logout remains visible. A restart never silently reconnects a human. End a surviving grant with logout before obtaining a new one. An ambiguous attended request blocks replay until the issuer's maximum one-hour JWT lifetime plus one minute has passed.

The agent monitors logind lock, inactivity, session removal and sleep preparation. A lost monitor or failed state check also ends local access. The agent cancels pending map work, closes the kernel gate, withdraws the launcher view and releases the sleep delay before requesting remote logout. Check for `local_session_ended_logout_unconfirmed` after an outage. Unlocking or waking the machine cannot restore the old transport. Verify the desktop locker actually reports lock state to logind on each target.

## Interpret installation and withdrawal

The coordinator signs each full topology for a specific cluster, grant, origin, peer, boot and session. Before changing routes, the daemon records replay floors and retained negative prefixes. It closes the gate, reconciles its marked WireGuard interface, verifies routes and gateway endpoints, reads back private DNS and publishes the bounded kernel policy. Only after Management confirms the receipt does the launcher view become current.

The root-owned `/run/netbranch/<role>/network.json` includes only the assigned interface, address, network ID, generation, serial, exclusive UTC deadline in seconds and current site DNS/service records. The human file grants read access through a named POSIX ACL to the commissioned UID. Readers must check both the map deadline and each site's `until`. Replacing an unchanged map is atomic. A different grant or changed topology removes the previous file before installation. Disconnect, expiry and failed installation remove it. The file reports policy installation. It cannot establish remote packet delivery.

A plan lasts at most 15 seconds. The issuer, WAVE stream, gateway health, peer cutoff and machine credential may shorten it. The machine decision window can be two seconds or shorter, so latency, whole-second plan rounding and the 250 ms early kernel cutoff matter. Loss of contact cannot extend the prior policy. A backward clock step or a wall/boot discrepancy outside the installer tolerance closes admission. Withdrawals leave private-prefix denial and negative DNS protections in place.

This profile uses IPv4 gateway endpoints from the authenticated inventory. It supports always-on central peers and demand-driven WireGuard handshakes to other stations. It does not establish a Signal/ICE relay fallback, select a different entry site automatically, perform unattended key rotation or infer path quality from an acknowledgment. Devices behind an unreachable UDP endpoint need a separately qualified path. Keep those deployment checks open.

## Coordinator loss and LAN continuity

The station agent supervises connectivity itself. Keep the systemd unit
running. Loss of one member permits immediate selection of the alternate.
On transport loss at every configured origin, the agent waits an independent
uniform interval of 5 to 10 seconds before the next probe cycle. The deadline
is shared with local commands. Repeating `status` or `connect` does not
resample the deadline. With HA off, the same timer applies to the single
origin. A healthy alternate remains selected when the primary returns.

The selection process verifies the TLS hostname, cluster, network and
Management identity. Denial does not start another login. A mismatched
member is quarantined. Pending enrollment or a possibly committed write
must be reconciled before another attempt. Fresh signed plans retain the
existing WireGuard configuration across a member change when all routes,
peer keys, addresses, resolvers and transport destinations are identical.
The new lease is published only after live readback. A changed map takes
the guarded replacement path.

`status` reports `origin`, `transition_ms` and `attended` when applicable.
During a full outage `next_probe_ms` is the estimated UTC Unix time of
the next attempt. The internal timer is monotonic.

| `continuity` | Meaning |
|---|---|
| `existing_lease` | Previously admitted paths can continue only until their individual deadlines. |
| `isolated` | No remote packet authorization remains. A station can continue serving its own LAN. |
| `local_dns` | Only the station's provisioned local names are active in the agent's resolver fragment. |

For a station with directly connected service hosts, add the optional
table below at the **end** of the protected station profile. Substitute
the actual private site zone, LAN interface, allocation and owner-approved
hosts. Either omit the entire table or populate all fields.

```toml
[local]
zone = "chicago.wavenet.lan"
interface = "eth0"
service_prefix = "172.22.1.0/24"

[local.hosts]
auth = "172.22.1.10"
audio = "172.22.1.11"
```

Only simple host labels and directly connected private IPv4 destinations
are supported. The LAN must be independent of the WireGuard interface.
The zone must fall under a statically protected DNS parent. These local
pins must match the site zone and service block in every accepted plan.
On an outage with no usable lease, the agent replaces mesh forwarders with
zero-TTL local A records and checks them through the resolver. The station
checks LAN paths again on subsequent failed probe cycles. The private
parent denies all other children. This affects users of the station's
dedicated resolver. It does not configure a separate LAN name server.

Maintain local WAVE authentication, LAN routing, service processes and
host firewalls independently. There is no disconnected mesh enrollment,
new grant, automatic extension of authority, cross-site DNS fallback or
remote administration. A station using the short machine decision may lose
remote access before the next probe. Remove the local table when the LAN
assignment is retired. Explicit disconnect or stopping the agent clears
its temporary names. A successful fresh map replaces them.

## Fresh CLI issuance

A verified sign-in may arrive immediately after a withdrawal reader poll.
The coordinator allows up to three seconds for the exact acknowledged
issuance before taking the network lock. Reader scheduling alone can
consume 2.1 seconds. The request, token and transport deadlines still
apply. The protected transaction repeats its admission checks. An explicit
shorter client budget can end a first attempt before the receipt arrives.
Reconcile any uncertain operation before a fresh sign-in.
