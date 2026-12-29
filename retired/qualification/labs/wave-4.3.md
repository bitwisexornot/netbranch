<!-- wave-4.3.md|retired/qualification/labs/wave-4.3.md|rev 4.3.0 -->
# WAVE and NetBranch integration checks

Use a clean Debian 13 amd64 guest for each privileged stage. Build from a reviewed commit on the host. Keep the tested source tree, executable hashes, guest image digest and redacted console transcript together. A skipped case or an empty selection needs investigation. Never copy a live issuer, deployed peer profile or production DSN into the test environment.

## Build the integration tests

Use Go 1.26.10 or 1.26.12, the regular optimizer, a Debian-compatible C++20 compiler and OpenSSL 3. Run this Bash block from the NetBranch repository on the build host. Set the shell variable `out` to an unused absolute directory outside the repository.

```bash
set -euo pipefail
umask 077
[[ "$out" = /* && ! -e "$out" ]]
mkdir -m 700 "$out"
mkdir "$out/nb-bin"
make -C nb-cert -j2 B="$out/nb-cert/build"
for pkg in shared/machine shared/auth/jwt shared/leasewindow client/internal/portal \
  retired/installers/_v4/native/dashboard/portalguard management/server/authority \
  management/server/workload management/internals/shared/grpc shared/management/client \
  client/internal client/cmd; do
  go test -c -mod=readonly -buildvcs=false -p 3 -ldflags='-s -w' \
    -o "$out/nb-bin/${pkg##*/}.test" "./$pkg"
done
go test -c -tags=integration -mod=readonly -buildvcs=false -p 3 -ldflags='-s -w' \
  -o "$out/nb-bin/guard.test" ./client/internal/leaseguard
(cd "$out" && sha256sum nb-bin/*.test tools/pki/nb-cert/build/nb-cert* > SHA256SUMS)
```

Use a verified read-only channel to transfer that directory's contents into a fresh guest under `/opt`. Verify the manifest against the independently recorded host digest before running the tests. The guest needs iproute2, util-linux, systemd-detect-virt, OpenSSL, an accurate clock and kernel WireGuard and nftables support.

## Identity and admission

The PostgreSQL fixture creates and drops schemas and temporary roles. Provide an isolated PostgreSQL 17 writer dedicated to the run. Allow only a restricted TCP path to that writer with TLS, a verified server name, a separate test login and no Unix listener. The non-superuser fixture login needs schema creation, temporary objects and permission to create, assume and clean up its temporary test roles. On PostgreSQL 17 use `ALTER ROLE nb_test SET createrole_self_grant TO 'set,inherit'` for that isolated login before connecting. Stage the connection string in `/opt/pg/dsn` mode 0600 with private certificate and key paths. Use no default route. Run the following inside the guest as root.

```bash
set -euo pipefail
cd /opt
sha256sum --check --strict SHA256SUMS
for name in machine jwt leasewindow portal portalguard; do
  "./nb-bin/$name.test" -test.v -test.timeout=120s
done
./nb-bin/authority.test -test.v -test.timeout=240s -authority-test-dsn-file /opt/pg/dsn
./nb-bin/workload.test -test.v -test.run '^TestReviewCustody'
./nb-bin/grpc.test -test.v -test.run '^Test(DurableSync|LoginAuthPubKey|EncodeSessionExpiresAt|ValidateTunnelPeerLiveLease|Machine)'
./nb-bin/client.test -test.v -test.run '^Test(AdmissionDeadline|LateEndpoint|QueuedEndpoint|InstallationReceipt|EncryptedInstallationReceipts|ManagedSync|InfoToMetaData|Machine)'
./nb-bin/internal.test -test.v -test.run '^Test(PeerLease|MachinePeer)'
./nb-bin/cmd.test -test.v -test.run '^Test(MachinePublic|NativeLoginRejectsLegacySetup|ValidateExtendFlags|TerminalLoginError)'
```

`TestMachineTLSReconnect` runs the encrypted Management client against an in-process TLS gRPC fixture. `TestMachineRoutingPeer` exercises the native issuer and actual authority SQL. `TestRenewalRequiresLivePredecessor` checks the writer's human session transitions. The [paired WAVE test](../../../docs/identity/WAVE_LOGIN.md) separately exercises the production token exchange. The eight-hour clock test advances simulated time.

## Kernel packet enforcement

Run each test in a separate network namespace inside the same disposable guest.

```bash
set -euo pipefail
cd /opt
test "$(systemd-detect-virt --vm)" = qemu
install -m0600 /dev/null /run/netbranch-qemu-stage01
modprobe wireguard
modprobe nf_tables
unshare --net sh -ec 'ip link set lo up; /opt/nb-bin/guard.test -test.v -test.run "^TestIsolatedKernelDeadline$"'
unshare --net /opt/nb-bin/guard.test -test.v -test.run '^TestKernelLeasePackets$'
unshare --net /opt/nb-bin/guard.test -test.v -test.run '^TestIndependentPeerPackets$'
```

## Commissioned pair

On an isolated deployment, use the [machine runbook](../../../tools/pki/nb-cert/README.md) and [placement contract](../../installers/_v4/native/placement.md). Confirm real Management maps, routes and DNS on the installed daemon. Check the signed user and both enrolled machines. Verify traffic in each direction, account limits, key rollover, Management reconnection, clock discontinuity, live grant withdrawal, both rack transitions and denial when both arms are withdrawn. Confirm behavior through an entire attended session and its cutoff. Record offline isolation procedures. Destroy disposable profiles, keys and test databases when finished.
