<!-- STATION_TEST.md|client/internal/meshagent/STATION_TEST.md|rev 5.0.1 -->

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

## Single boot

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

## Unattended second boot and forwarded service tests

Use a separate, fresh systemd guest and the same package, manifest,
Unbound setup and reserved address ranges. Give QEMU a disposable,
writable snapshot that survives reset. Permit the virtual machine to
reboot and disable any first-boot image customization on subsequent
boots. Keep both boots isolated with no default route, a persistent
loopback resolver in `/etc/resolv.conf` and no existing endpoint state.
Run these commands as root inside the guest after installing the
package. Supply the newly compiled `station.test` and the
[guest driver](station-reboot) from this directory.

```sh
install -d -m 0700 /opt/station
install -m 0700 station.test station-reboot /opt/station/
install -m 0600 /dev/null /opt/station/.disposable
bash /opt/station/station-reboot prepare
```

This driver reboots and then powers off the guest. It writes disposable
service configuration, entries in `/etc/hosts`, IPv4 forwarding policy,
an enabled observation unit and a root-only coordinator fixture in
`/root/station-boot.json`. Keep the entire disk inside the test boundary
and discard it afterwards. Never reuse the synthetic identities or
export the fixture. The first boot enrolls the agent and verifies its
first signed topology and UDP echo. The test stops the unit and enables
it for startup. On the next boot the observer makes no start or connect
request before it reads a fresh installed map. It verifies the running
unit, installation credentials, serial progression, a different kernel
boot identity and a new session and grant. The second simulated site
gets a fresh peer key on this boot.

Require all of the following on the serial console.

- `STATION_MARGIN` reports the signed plan's two-second decision window for
  all 1,000 issuance millisecond offsets. The usable time excludes the
  fraction lost when the deadline is rounded down to a whole second and
  the 250 ms kernel reserve. The check models a one-second install cost
  separately from the packet exercise. It measures no production latency.
- `STATION_ENROLLED`, `STATION_REBOOT`, `STATION_COLD`, then
  `STATION_BOOT_PASS`. With both fixture origins still offline, the
  private name must be absent, with no map, interface or active DNS
  fragment.
- `STATION_LAN` at A, B and after rotation. At each point a service on
  a separate LAN namespace exchanges traffic with a remote service and
  a client return prefix. Check all four directed UDP paths, three TCP
  streams with verified source addresses and payloads, no default route, and Unbound
  resolution of `app.station2.wavenet.lan.` through the tunnel. IPv4 UDP
  with DF must pass at 1,380 bytes and fail at 1,381 between services in
  each direction. Those sizes include IPv4 and UDP headers.
- `STATION_DENIED` after expiry, storage interruption and explicit denial.
  The test requires no delivery in either service direction and an
  NXDOMAIN answer without another forwarded lookup.
- `STATION_STORAGE_PASS`. After reboot and before rotation the fixture
  copies the station identity and checkpoint onto a 256 KiB tmpfs.
  Filling only that mount produces ENOSPC. The unit must stop without
  sending another proof. Restoring space and starting the unit must
  admit a new topology and pass traffic.
- `STATION_PASS`, the passing Go test and `STATION_END_0`.

The observer uses the same simulated decision service and grant duration
as the single-boot trial. It proves kernel forwarding through one
installed station and a fixture WireGuard peer. It does not qualify
issuer feed pagination, receipt loss, CRL updates, the production
machine decision horizon or negotiation of the underlying transport.
