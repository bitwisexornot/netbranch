<!-- README.md|client/internal/meshagent/v6/README.md|rev 4.0.0 -->
# Direct IPv4 Linux agent

This client joins the [NetBranch v6 coordinator](../../../../management/server/mesh/v6/)
over authenticated HTTPS and establishes a direct kernel WireGuard interface.
It operates on a dedicated interface named `netbranch6`. The v5 agent keeps
its existing command names and private state.

## Prerequisites and configuration

Use a Linux kernel with WireGuard, IPv4, netlink and nftables. The service
requires root, `/usr/sbin/nft` and a fixed IPv4 endpoint reachable directly
from other peers. Grant UDP access to the configured port wherever an
upstream policy would otherwise block those peers. The agent uses Go
netlink bindings for WireGuard and routes. It does not require the
`wg-quick` service. Keep other interfaces and forwarding under their
existing owners. Resolve conflicting routes for `100.64.0.0/10` first.

The installer renders a protected `/etc/netbranch/agent.toml`. A machine
uses settings like the following.

```toml
# agent.toml|/etc/netbranch/agent.toml|rev 4.0.0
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

The installer runs the preflight and starts the service. The commands
below are useful for troubleshooting the individual stages.

```bash
agent=/usr/local/libexec/netbranch/netbranch-mesh-agent
config=/etc/netbranch/agent.toml
sudo "$agent" -action check-v6 -config "$config"
sudo systemctl start netbranch-mesh-agent
sudo "$agent" -action status-v6 -config "$config"
sudo ip -4 route show dev netbranch6
sudo nft list table ip netbranch_lease
```

A pending human status shows the review URL and confirmation code. Check
the label and code in the browser, approve the device and complete the
WAVE sign-in. A machine consumes its invitation once. Interrupted first
registration recovers through the persisted operation and device key.
The private file `device.json` holds that key, the pinned Management key,
network UUID, latest serial and enrollment receipt. Preserve it across
service restarts. Status returns success only with an interface and a
nonexpired recorded lease.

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

## Failure handling and code map

| File | Responsibility |
| --- | --- |
| [config_linux.go](config_linux.go) | Strict TOML, secret file checks, exclusive state owner, atomic private identity and receipt persistence. |
| [client_linux.go](client_linux.go) | IPv4 HTTPS, pinned discovery, protected requests, browser or invitation enrollment, reconnect, stream and acknowledgement. |
| [wireguard_linux.go](wireguard_linux.go) | Validate network, serial, generation, address, endpoint and time limits. Manage one kernel interface, peer /32 routes and timed firewall membership. |
| [Wire messages](../../../../shared/mesh/v6/wire.go) | Shared authenticated device request, receipt, peer and lease schemas. |

The client acknowledges a full snapshot only after applying and saving it.
An application error removes the interface and reports failure. Loss of
the management stream triggers withdrawal and a fresh login with jittered
backoff. A stale or refused identity cannot keep forwarding. The dedicated
IPv4 nftables table accepts current peer addresses only until the map
expires. It blocks forwarding on this interface even while the service is
healthy. A systemd post-stop cleanup can delete the interface after a crash.
The agent leaves unrelated interfaces, default routes and tables alone.

Only direct peer IPv4 traffic is in scope. There is no automatic subnet
publication, default route, IPv6, NAT discovery or relay fallback in this
agent. A successful coordinator status and map ACK do not prove that the
UDP path between any particular pair is usable. Verify a peer address in
each direction after installation.
