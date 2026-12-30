<!-- site-lan.md|tests/installers/site-lan.md|rev 4.0.0 -->
# Reproduce a private site route on Ubuntu 26.04

This exercise runs two machine enrollments and a separate LAN host inside
one disposable QEMU guest. It verifies Linux routes, the WireGuard path,
site ownership, scope and withdrawal. Human browser approval and a WAVE
application login require separate tests.

## 1. Prepare a disposable guest

Use the isolated Ubuntu Server 26.04 amd64 guest with systemd, iproute2,
nftables and kernel WireGuard. Start the [coordinator](../../management/server/mesh/v6/)
on the guest with schema migrations through 005, a dedicated PostgreSQL 17
writer, working issuer registration, machine permission and All-to-All on.
Use the actual local HTTPS proxy address on the guest. This example uses
`10.77.0.11:443` and an origin resolvable through the guest's existing
hosts file even inside an isolated namespace. Use a trusted public CA or
place a lab CA certificate in the private working directory as `edge.crt`.
The qualification used a private TLS root and a disposable test issuer.

Use a root shell in the guest. Set `agent` to a source-built Linux agent
and `mesh` to the matching coordinator. Choose unused names and a new
directory on every run. Preserve the supplied origin exactly.

```bash
set -euo pipefail
umask 077
d=$(mktemp -d /root/site-test.XXXXXXXX)
agent=/usr/local/libexec/netbranch/netbranch-mesh-agent
mesh=/usr/local/libexec/netbranch/netbranch-mesh
profile=/etc/netbranch/central.toml
origin=https://connect.example.org
"$mesh" invite-v6 --config "$profile" --output "$d/client.invite"
"$mesh" invite-v6 --config "$profile" --output "$d/gateway.invite" --site 42
```

Use a reserved, unclaimed test site. The two one-use invitations must
differ. Never print or transfer either token in logs or command arguments.

## 2. Connect the endpoints and the isolated service

The two endpoints share a test bridge for their direct IPv4 transport.
The LAN target has no default route or overlay return route.

```bash
ip link add qalan0 type bridge
ip addr add 10.98.19.1/24 dev qalan0
ip link set qalan0 up
for item in client:2 gateway:3; do
    name=${item%:*}
    address=10.98.19.${item#*:}
    ip netns add "$name"
    ip link add "p$name" type veth peer name uplink netns "$name"
    ip link set "p$name" master qalan0
    ip link set "p$name" up
    ip -n "$name" link set lo up
    ip -n "$name" addr add "$address/24" dev uplink
    ip -n "$name" link set uplink up
    ip -n "$name" route add 10.77.0.11/32 via 10.98.19.1
    cat >"$d/$name.toml" <<TOML
# $name.toml|site LAN exercise|rev 4.0.0
schema = 1
coordinator = "$origin"
role = "machine"
installation_id = "$(cat /proc/sys/kernel/random/uuid)"
state_dir = "$d/state-$name"
endpoint = "$address:51820"
invitation_file = "$d/$name.invite"
label = "$name"
TOML
    if test -f "$d/edge.crt"; then
        printf 'ca_file = "%s/edge.crt"\n' "$d" >>"$d/$name.toml"
    fi
done
echo 'gateway_site = 42' >>"$d/gateway.toml"
ip netns add service
ip -n gateway link add lan0 type veth peer name lan1 netns service
ip -n gateway addr add 172.16.42.254/24 dev lan0
ip -n gateway link set lan0 up
ip -n service link set lo up
ip -n service addr add 172.16.42.4/24 dev lan1
ip -n service link set lan1 up
ip netns exec gateway cat /proc/sys/net/ipv4/conf/lan0/forwarding
```

Expect initial forwarding to be zero in a fresh namespace. The numbered
invitation, the configured site and the gateway's local `.254/24` must
agree. A local probe must refuse a profile naming an absent site. The
coordinator separately checks the invitation's assigned number during
redemption. A second active gateway for that number must fail.

## 3. Apply the map and verify the route

```bash
for name in gateway client; do
    ip netns exec "$name" "$agent" -action check-v6 -config "$d/$name.toml"
    systemd-run --unit="test-site-$name" --collect \\
        --property="NetworkNamespacePath=/run/netns/$name" --property=UMask=0077 \\
        "$agent" -action run-v6 -config "$d/$name.toml"
done
for attempt in {1..120}; do
    if ip -n client -4 route show dev netbranch6 2>/dev/null | grep -q '172.16.42.0/24'; then break; fi
    sleep 1
done
for name in gateway client; do
    ip netns exec "$name" "$agent" -action status-v6 -config "$d/$name.toml"
done
ip netns exec client runuser -u lab -- ip -j -4 route get fibmatch 172.16.42.4
ip netns exec client runuser -u lab -- ip -j -4 route get 172.16.42.4
ip netns exec client runuser -u lab -- ip -j -4 addr show dev netbranch6
ip netns exec client ping -c 3 -W 6 172.16.42.4
ip netns exec gateway cat /proc/sys/net/ipv4/conf/{all,uplink,lan0,netbranch6}/forwarding
```

The matching route must be exactly `172.16.42.0/24` on `netbranch6`.
The resolved host must use that same interface and its assigned
`100.64.0.0/10` source. Require three replies. The gateway enables
forwarding on its tunnel and dedicated LAN only. The global and uplink
settings must remain zero. Source translation to `172.16.42.254`
provides the return path. No host default gateway change is needed.

## 4. Withdraw and verify

```bash
systemctl stop test-site-gateway
ip netns exec gateway cat /proc/sys/net/ipv4/conf/lan0/forwarding
ip netns exec gateway "$agent" -action logout-v6 -config "$d/gateway.toml"
for attempt in {1..60}; do
    if ! ip -n client -4 route show dev netbranch6 | grep -q '172.16.42.0/24'; then break; fi
    sleep 1
done
ip netns exec client "$agent" -action status-v6 -config "$d/client.toml"
if ip netns exec client runuser -u lab -- ip -j -4 route get 172.16.42.4; then
    echo 'Unexpected route after withdrawal' >&2
    exit 1
fi
systemctl stop test-site-client
ip netns exec client "$agent" -action logout-v6 -config "$d/client.toml"
```

The dedicated LAN setting must return to zero. The client must remain
active and receive a higher generation after gateway logout. Its lookup
must fail because this isolated namespace has no default route. On a
physical workstation, verify the authorized tunnel route has disappeared
and do not fall back to an unrelated interface. Discard the guest overlay
and its temporary enrollment files after collecting redacted results.

## Recorded Ubuntu 26.04.1 observation

These examples show the unprivileged Linux route responses from the
additional test-site grant. The assigned addresses depend on previous
enrollments. The first lookup asked for the matching route.

```json
[{"dst":"172.16.42.0/24","dev":"netbranch6","scope":"link","prefsrc":"100.64.0.5","flags":[]}]
```

The second lookup asked for the individual destination.

```json
[{"dst":"172.16.42.4","dev":"netbranch6","prefsrc":"100.64.0.5","flags":[],"uid":1000,"cache":[]}]
```

The WireGuard link reported `UP`, `LOWER_UP` and operational state
`UNKNOWN`. Its IPv4 address was `100.64.0.5/32`. All three pings
succeeded. Gateway logout advanced the client's map from generation 10
to 11 and serial 5 to 6. The subsequent lookup failed with
`Network is unreachable`. This confirms the network checks using a
machine enrollment in an isolated namespace. It does not certify a
graphical workstation session.
