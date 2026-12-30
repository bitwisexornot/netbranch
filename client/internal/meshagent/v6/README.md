<!-- README.md|client/internal/meshagent/v6/README.md|rev 6.0.3 -->
# NetBranch 6.0 Linux agent

This client joins the [NetBranch v6 coordinator](../../../../management/server/mesh/v6/)
over authenticated HTTPS and establishes a kernel WireGuard interface.
It operates on a dedicated interface named `netbranch6`. The v5 agent keeps
its existing command names and private state.

## Prerequisites and configuration

Use a Linux kernel with WireGuard, IPv4, netlink and nftables. The service
requires root, `/usr/sbin/nft`, the dummy network driver and a locally
assigned IPv4 address with a free UDP port. Allow the selected port for
direct connectivity. When the fixed endpoint is unreachable the agent can
attempt an authenticated ICE path and use the coordinator's secure Relay.
Allow outbound TCP 443 and UDP 3478 to the coordinator. Direct ICE also
uses ephemeral UDP ports. See [path selection and DNS](TRANSPORT.md). The agent uses Go
netlink bindings for WireGuard and routes. It does not require the
`wg-quick` service. Keep other interfaces and forwarding under their
existing owners. Resolve conflicting routes for `100.64.0.0/10` first.

The installer renders a protected `/etc/netbranch/agent.toml`. A machine
uses settings like the following.

```toml
# agent.toml|/etc/netbranch/agent.toml|rev 6.0.1
schema = 1                       # Endpoint format.
coordinator = "https://connect.example.org" # Exact HTTPS origin on 443.
role = "machine"                 # Use human for a same-tab browser join.
installation_id = "99be38ce-ade1-4e41-83bc-951e5876dcff" # Generated once.
state_dir = "/var/lib/netbranch/agent" # Dedicated root-owned 0700 location.
endpoint = "10.77.0.12:51820"    # Locally assigned IPv4 and reachable UDP port.
label = "build"                  # Lowercase peer label.
invitation_file = "/etc/netbranch/secrets/agent/build.invite" # Machine only.
# ca_file = "/etc/netbranch/roots/management.crt" # Optional private HTTPS CA.
```

A human profile omits `invitation_file`. Keep that file mode 0600 when
present. Obtain it from an administrator through a protected channel.
Installations sharing a key or state directory would share identity.
Never clone state between hosts. Keep the generated ID, label and endpoint
stable for an enrolled device. Changing them requires re-enrollment.

## Operator actions

The installer runs the preflight and starts the service. A machine starts
enrollment immediately. The human service waits for the foreground user.
Use a local console, X11 or Wayland session with systemd-logind. The local
client checks the running daemon and needs no configuration or sudo.

```bash
netbranch doctor
netbranch up
netbranch status
netbranch status --json
```

The commands above also work with the installed
`/usr/local/libexec/netbranch/netbranch-mesh-agent` executable. Graphical
login opens the review page using `xdg-open` if present. A TTY displays
the exact link. On **Join Private** compare the label and code with the
agent. If both match, choose **Codes match · Sign in with WAVE**. A
[Site Manager](../../../../management/server/mesh/v6/README.md#use-site-manager)
inventory link cannot continue this device approval. Use the same
browser tab to finish sign-in. The daemon never receives a password.
The JSON command succeeds only for an active session. It reports the UID,
role, coordinator, IPv4 address, applied generation and serial, UTC expiry
and the list of installed site prefixes. Never use the JSON output as an
application credential.

Run `netbranch down` to stop the connection locally. Run `netbranch logout`
to retire a pending or approved registration. The agent first withdraws
local access, then asks Management to invalidate the admission and queue
any WAVE grant withdrawal. Only `retired` confirms completion. Retry
`netbranch logout` if connectivity interrupted the request. The agent
keeps the management pin and replaces the local enrollment key before
accepting a new approval.

A lock, sleep
request, seat switch, logout or loss of the logind monitor withdraws the
local link. After unlocking use `netbranch up` again. A new login session
requires a new approval. Commands from SSH and other local sessions cannot
control or reuse the active enrollment. The firewall admits locally
initiated application traffic from the enrolled UID and allows replies and
authorized echo checks. Run inbound services under the machine role.

Administrators can troubleshoot the service separately.

```bash
agent=/usr/local/libexec/netbranch/netbranch-mesh-agent
config=/etc/netbranch/agent.toml
sudo "$agent" -action check-v6 -config "$config"
sudo systemctl start netbranch-mesh-agent
sudo "$agent" -action status-v6 -config "$config"
sudo ip -4 route show dev netbranch6
sudo nft list table ip netbranch_lease
```

A pending human status shows the review URL and confirmation code.
A machine consumes its invitation once. Interrupted first
registration recovers through the persisted operation and device key.
The private file `device.json` holds that key, the pinned Management key,
network UUID, latest serial and enrollment receipt. The human role uses
separate root-owned `user-UID/device.json` files. Preserve them across
service restarts. Status returns success only with an interface and a
nonexpired recorded lease.

For machine maintenance use the following commands.

```bash
# Disconnect without retiring this identity.
sudo systemctl stop netbranch-mesh-agent
# Remove leftover owned state from the kernel if shutdown was interrupted.
sudo "$agent" -action withdraw-v6 -config "$config"
# Permanently retire the enrollment. This needs a working coordinator.
sudo "$agent" -action logout-v6 -config "$config"
```

The stop action leaves the private identity available for reconnection.
A successful logout changes server state and cannot be undone by restoring
a previous local file. Require a fresh invitation for a replacement machine.

### Upgrade order

Upgrade both coordinators and the existing Signal and Relay units first.
The new agent requests a proof-bound transport ticket in the encrypted
Sync payload. Earlier v6 coordinators reject this field. Updated coordinators
accept a legacy direct-only agent until the agent upgrade. Leave the v5
store isolated. No v5 grants, machine approvals or environment variables
are imported.

An earlier v6 machine can reuse its private state directory. A human
profile from before local session isolation cannot be assigned to a user
automatically. Stop the service and explicitly retire the old unscoped
registration using the administrator `logout-v6` command above. Only upon
success is the old protected file renamed `retired-OPERATION.json`. Keep it
private. Restart the service, then request a new enrollment from the local
session. Do not reinstate a retired identity during rollback.

## Connect a site LAN

A remote workstation uses an ordinary human or machine enrollment. Its
agent receives authorized numbered sites from Management. Keep
`gateway_site = -1` in the installer recipe on every ordinary endpoint.
The generated runtime file omits this key. A site gateway is the only
machine that should specify an integer from 0 through 254.

1. Check the central host's verified site export and assign the
   corresponding `172.16.N.254/24` to the dedicated LAN interface.
   Use a separate, reachable IPv4 interface for the WireGuard endpoint.
2. Obtain a [site-bound invitation](../../../../management/server/mesh/v6/#assign-an-enrolled-lan-to-a-gateway).
   Assign the matching number in the private gateway recipe. The runtime
   probes the local interface and the coordinator verifies the invitation.
3. Start the agent. Check that an ordinary endpoint receives a route via
   `netbranch6` and can contact an approved service on that site.
   On a workstation already physically attached, a directly connected
   kernel /24 route takes precedence. Other overlaps and routes covering
   a VPN endpoint stop application of the map.

```bash
# On a remote workstation, substitute an actual enrolled service address.
sudo /usr/local/libexec/netbranch/netbranch-mesh-agent -action status-v6 -config /etc/netbranch/agent.toml
ip -4 route get 172.16.42.6
# On the gateway, inspect the time-limited access sets and translation rule.
sudo nft list table ip netbranch_lease
```

The gateway allows only overlay-initiated transit to its dedicated LAN
and tracked replies. Source translation to `.254` supports LAN machines
without a route back to the overlay. Local LAN services see that gateway
address, so retain application-level authentication. The agent writes
no global forwarding setting. If it enables per-interface forwarding on
the selected LAN, it blocks unrelated transit and records ownership in
its private directory for restoration on withdrawal. Existing
administrator-enabled forwarding stays enabled. It leaves LAN DHCP,
site DNS, external interfaces and default routes under their existing
owners. Use the workstation kit's host mappings for private WAVE names. An
administrator can withdraw the gateway route without retiring the machine.
Forwarding is restored to its prior state. Only the original invitation's
site can be shared again.

### Maintenance and interface ownership

Stop the agent and confirm the route has withdrawn before renaming,
replacing or repurposing a LAN interface. Do not place the UDP endpoint on
the same physical interface as the dedicated LAN, including a secondary
address on that interface. The agent checks the local gateway address and
prefix. The operator must verify the physical separation and compare the
selected number with the enrolled inventory.

If interface deletion or forwarding restoration fails, isolate the gateway
and inspect the owned link, `/var/lib/netbranch/agent/gateway-forwarding`
and per-interface settings before reuse. Recovery depends on the original
interface name and index. Confirm the expected LAN forwarding value and
absence of stale `netbranch6` routes before restoring access. Keep other
firewall owners and unrelated routing settings intact.

## Failure handling and code map

| File | Responsibility |
| --- | --- |
| [config_linux.go](config_linux.go) | Strict TOML, secret file checks, exclusive state owner, atomic private identity and receipt persistence. |
| [client_linux.go](client_linux.go) | IPv4 HTTPS, pinned discovery, protected requests, browser or invitation enrollment, reconnect, stream and acknowledgement. |
| [wireguard_linux.go](wireguard_linux.go) | Validate network, serial, generation, address, endpoint and time limits. Manage one kernel interface, peer /32 routes and timed firewall membership. |
| [site_linux.go](site_linux.go) | Derive authorized numbered IPv4 LANs, preserve connected local routes and restore forwarding on withdrawal. |
| [attended_linux.go](attended_linux.go) and [control_linux.go](control_linux.go) | Local socket, UID and logind session ownership, rejoin and desktop launch. |
| [paths_linux.go](paths_linux.go) and [ice_linux.go](ice_linux.go) | Peer-authenticated Signal, WireGuard counters, ICE and encrypted WebSocket fallback. |
| [dns_linux.go](dns_linux.go) | Local private A records and split resolver routing for the enrolled suffix. |
| [Wire messages](../../../../shared/mesh/v6/wire.go) | Shared authenticated device request, receipt, peer and lease schemas. |

The client acknowledges a full snapshot only after applying and saving it.
An application error removes the interface and reports failure. Loss of
the management stream triggers a new challenge and jittered backoff.
A disconnected device may use only its current permissions until the
original absolute or elapsed cutoff, whichever occurs first. A denial or
expired lease withdraws the path. A machine keeps private peer names
unavailable locally during the outage and automatically requests a fresh
login and map when the coordinator returns. The dedicated
IPv4 nftables table accepts current peer addresses only until the map
expires. Transit is denied unless an explicit gateway grant and the
local site setting match. A systemd post-stop cleanup can delete the interface after a crash.
The agent leaves unrelated interfaces, default routes and tables alone.

The agent installs individual peer and authorized site routes only. It
never adds an Internet default route or enables IPv6 on the managed links.
A map acknowledgement confirms application. Verify bidirectional
reachability separately with the [transport procedure](TRANSPORT.md).
