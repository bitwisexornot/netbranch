<!-- STATION_TEST.md|client/internal/meshagent/STATION_TEST.md|rev 5.0.0 -->

# Installed station renewal and cutoff

Use a disposable Debian 13 QEMU snapshot with no uplink. The test
creates one station identity and retains its private checkpoint inside
the snapshot. Discard the snapshot after reviewing the results. Do not
export the operator profile, state directory or private keys.

On the host, build the agent Debian package and compile the integration
test during the same build window.

```sh
go test -p 3 -mod=readonly -tags integration -c -o /absolute/staging/station.test ./client/internal/meshagent
```

In the guest, install the matching package, verify its SHA-256 manifest
and provision Unbound for `wavenet.lan` as described in
[the endpoint guide](../../../infrastructure_files/native/mesh/ENDPOINTS.md).
Start with no endpoint profiles or station state. Reserve loopback TCP
54001 and 54002, UDP 55184, synthetic underlay 192.0.2.64/30, overlay
100.123.0.0/16 and two /24 allocations numbered 1 and 2 in each of
10.123.0.0/16 and 172.29.0.0/16. Keep the normal Linux routing rules.

```sh
install -m 0600 /dev/null /run/netbranch-qemu-stage01
modprobe wireguard
modprobe veth
echo 1 >/proc/sys/net/ipv4/ip_forward
echo '127.0.0.1 arm-a.mesh.test arm-b.mesh.test' >>/etc/hosts
/opt/station.test -test.v -test.timeout=130s -mesh-station-guest
```

Require exit status zero, a passing `TestInstalledStation` and a
`STATION_PASS` record. The installed service must generate registration
keys locally, obtain verified decisions from A and B over separate TLS
origins, install each signed topology and return the matching receipt.
The test checks a stable interface and UDP socket across the switch. It
then closes B, checks suppression of early probes, stops the daemon with
SIGSTOP and tests packet denial after expiry while the kernel link still
exists. On resume, the agent must remove its view, link and Unbound
fragment before recovering on A. A service restart with the next approved
credential revision must retain the boot identity, use a different
session and avoid another enrollment. Explicit denial must close access.

The fixture uses the production peer transport and a synthetic decision
store. It supplies grants at the 15-second policy horizon so a stopped
daemon and its kernel cutoff can be observed under emulation. It does
not test the shorter machine decision issued by Exchange, a production
registration or rotation transaction, or a machine reboot. The remote
endpoint is a kernel WireGuard peer in a second network namespace.
Traffic checks cover the directly addressed overlay endpoints. LAN
forwarding, external services and negotiated relay paths remain separate.
