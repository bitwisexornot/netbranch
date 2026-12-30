<!-- README.md|management/README.md|rev 4.2.2 -->

# NetBranch Management

Management synchronizes peer configuration and access policy. This fork requires an external identity authority. Legacy identity configuration, local user bootstrap, interactive proxy sign-in and new personal access token or setup key issuance are unavailable.

## Source deployment on Ubuntu 26.04

Use the [native installer](../installers/native/netbranch-install/README.md) for [Management v6](server/mesh/v6/README.md). The coordinator owns Private, invitation redemption, map generations and lease policy. The [browser adapter](server/mesh/browser/) exchanges a code with the approved issuer. A site-specific invitation controls the optional branch route. Apply the owner migrations to a dedicated writer before starting a restricted runtime. Check public HTTPS and the local `/readyz` resource separately.

From the reviewed checkout run `./setup` as an ordinary user and choose
`central` for a [guided installation](../installers/native/netbranch-install/README.md#guided-installation).
For the individual commands, start with `./setup build`.
Use `sudo ./setup prepare central /root/central.toml` to validate the
approved issuer, private inputs and deployment plan. After review run
`sudo ./setup install /root/central.toml`. Confirm
[WAVE enrollment and peer access](../installers/native/netbranch-install/README.md#verify-the-wave-connection)
before assigning routes.

The built-in [Site Manager](server/mesh/v6/README.md#use-site-manager) opens at the registered HTTPS origin. Its dark menu provides the device inventory, peer policy, invitations and pending approvals according to the WAVE grant. Rebuild the coordinator to ship UI changes. The browser requires no separate frontend installation.

## Existing schema 5 deployment

Use the [role installer](../installers/README.md) and the
[mesh coordinator](server/mesh/README.md) for 5.0. The build selects
`tools/mesh`. Running `./management` selects the standalone service, which uses
a different configuration and data model.

| Directory | Responsibility |
| --- | --- |
| [server](server/) | Mesh authority and readers, REST handlers, policy, stores, migrations and operational models. |
| [tools](tools/) | Coordinator CLI, commissioning utilities and separate issuer, credential and observation commands. |
| [cmd](cmd/) | Standalone Management entry points, token commands, proxy and administrator subcommands. |
| [internal](internal/) and [internals](internals/) | Read plans, domain controllers, storage adapters, integrations and shared implementation packages. |

## Standalone service reference

The remaining deployment notes describe separate pre-5.0 service contracts.
Never apply these JSON and YAML profiles to a mesh coordinator.

For the previous site installer, consult the [archived guide](../retired/installers/_v4/native/INSTALLER.md). The [Combined service](../services/composition/combined/cmd/config.go) uses YAML and reads its verification profile from `server.identity`. Standalone Management uses JSON and reads the profile from `Identity`.

To prepare a standalone node, start from [management.example.json](../retired/installers/_v4/native/management.example.json). Replace every placeholder. Both replicas need the same reviewed public endpoints, peer-token Ed25519 signing key and data encryption key. Authorize only the intended Management signer on Signal and Relay. Keep the external identity signing key off both nodes.

Run [fresh commissioning](tools/commission/README.md) once per site and configure [isolated stream readers](tools/issuer-sync/README.md) before sending any user traffic. The [host access guide](../retired/releases/docs/Host_Access.md) covers the additional issuer and destination policies for SSH and VNC. An account owner alone does not receive host access.

- Store the completed configuration in `/etc/netbranch/secrets/management.json`. Restrict the directory to approved service principals. Use mode `0400` or `0600` for the configuration and its secrets, owned by the account that reads them.
- Set the issuer, tenant, dashboard and client origins and HTTPS verification key URL to their exact agreed values. Install the corresponding CA bundle at `/etc/netbranch/trust/issuer.pem` with administrator-controlled write access. Keep the authority’s private signing keys off the Management nodes.
- Set `DeploymentFile` to `/etc/netbranch/deployment.json` and use the same approved bytes on both replicas. Keep this policy root-owned and read-only to the service. Its public profile digest must match the service profile. Install the protected peer signer under `/etc/netbranch/secrets/management-signing.pem` as specified in `PeerAuth.SigningKeyFile`.
- Set `ManagementHAConfigFile` to `/etc/netbranch/secrets/management-ha.yaml`. Use the [HA example](../retired/installers/_v4/native/management-ha.example.yaml) to reference private Management and event PostgreSQL connection files and the Redis URL file. Verify database TLS and hostname validation before starting a node.
- The example binds to loopback. Terminate external TLS at the trusted edge and forward HTTP and gRPC to that listener. Expose only the required routes.

Run as the designated service account with a writable data directory. Use `netbranch-management management --help` to inspect the flags for your build. Listener flags may override file settings.

```sh
netbranch-management management --config /etc/netbranch/secrets/management.json --log-file console
```

An empty HTTP 204 from `GET /api/health/management` confirms the handler is reachable. Check database, key refresh and authenticated authorization separately.

## Protocol development

The [shared generator](../shared/management/proto/generate.sh) requires
an immutable Linux amd64 tool directory containing `bin/protoc` 34.1,
`bin/protoc-gen-go` v1.26.0, `bin/protoc-gen-go-grpc` v1.1.0 and the
compiler distribution’s matching `include` directory. The compiler SHA-256
pin is unchanged. The two Go plugins must match either the original pair
or the pair built with Go 1.26.12. Mixing the two pairs fails before
compilation. Matching version strings alone never selects a pair.

From the repository root, compare both fresh generations with the four
checked-in bindings. This check writes only to a new scratch directory.

```bash
set -euo pipefail
tools=/absolute/protobuf-toolchain
src=shared/management/proto
work=$(mktemp -d)
for round in a b; do
    mkdir "$work/$round"
    cp "$src"/{generate.sh,management.proto,proxy_service.proto} "$work/$round/"
    bash "$work/$round/generate.sh" "$tools" --all
    for file in {management,proxy_service}{,_grpc}.pb.go; do
        cmp "$src/$file" "$work/$round/$file"
    done
done
diff -r "$work/a" "$work/b"
```

To update reviewed schema changes, run the script in the source tree with
`--all` or `--proxy-only` and inspect the generated diff for both Management
and client compatibility. These pins apply only to Management and proxy
protobufs. Other schema families use their own generators.
