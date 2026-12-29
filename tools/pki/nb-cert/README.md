<!-- README.md|tools/pki/nb-cert/README.md|rev 1.0.0 -->
# NetBranch machine enrollment

The [5.0 installer](../../../installers/README.md) uses `netbranch-request`
with `pki.hpp` and `vault.hpp` on a station. The optional issuer, CGI panel
and `nb-tunnel` commands below are separate tools. The writer procedure
describes the earlier Management authority and must never be applied to
the 5.0 mesh databases. Examples live in [examples/pki](../../../examples/pki/).
Run build commands from the repository root.

Use **one dedicated NetBranch machine CA per site**. Enroll both A and B with their own keys, names, addresses and grants under that site's CA. WAVE remains the human identity provider. Keep the WAVE service trust store, NetBranch server TLS trust, portal operator issuer and machine CA separate. A machine certificate proves possession of the enrolled device key. The Management writer independently controls whether that peer can join.

## Components

| Program | Place | Purpose |
| --- | --- | --- |
| `nb-cert` | Peer and issuer | Generate a local private key and CSR, issue a pinned leaf, install and inventory public certificates |
| `nb-cert-portal` | Optional dedicated issuer host | Review staged requests, sign, inspect fingerprints, export public PEM and record retirement |
| `nb-tunnel` | Provisioning station | Register a disabled machine and explicitly enable, disable, inspect or rotate its grant |

The C++20 programs adapt the certificate, request validation and pinned certificate pane routines from WAVE 13.0.5. The native dependencies are included in [pki.hpp](pki.hpp) and [vault.hpp](vault.hpp). They use the distribution's OpenSSL 3 provider. The reduced profile needs no WAVE deployment, SQLite server, JavaScript framework or Go runtime. The separate administration script uses Python 3.11+ standard libraries, the OpenSSL CLI and PostgreSQL 17 psql. Configuration is file-backed. The CGI program consumes web request metadata from its server.

For disconnected sites, [stage the pinned Debian packages](OFFLINE.md) on the packaging workstation first. Build on the host for Ubuntu 26.04 or Debian 13. The offline lock applies only to Debian 13. Install programs only on the relevant roles. Keep the web service disabled unless provisioned.

```sh
sudo apt-get install --no-install-recommends g++ make libssl-dev openssl python3 postgresql-client-17
make -C tools/pki/nb-cert
make -C tools/pki/nb-cert install DESTDIR="$PWD/stage"
```

The staged programs are in `stage/usr/local/bin` and `stage/usr/local/libexec`. Distribute executables as root-owned files. The endpoint needs `nb-cert` and libcrypto. Compute its directory name on the provisioning station or install `nb-tunnel` and Python there too. Use a protected, local Linux filesystem with procfs, exclusive directory locks, durable rename and trusted parent directories. All private directories must belong to their respective service users with mode 0700. Private files use 0600. Keep service files outside the repository.

## Prepare the writer

Complete [site commissioning](../../../retired/releases/docs/COMMISSIONING.md) first. It installs the authority and browser views, including [host.sql](../../../management/server/authority/host.sql). Machine login requires the active version 2 authority and a matching deployment profile.

Back up the Management database. Apply [machine.sql](../../../management/server/authority/machine.sql) once under the site's migration lock, using the dedicated schema owner. Use a non-login, non-superuser owner of the Management schema. It needs access to the peer, account, authority and notification tables. Keep schema CREATE rights away from application roles. The registration routine and trigger run under this owner with an explicit search path. Grant the following to two distinct, pre-enrolled roles. Here `management_writer` represents the existing Management writer with its established application permissions.

```sql
GRANT SELECT ON public.authority_machines TO machine_operator, management_writer;
GRANT UPDATE(enabled,generation,leaf_sha256) ON public.authority_machines TO machine_operator;
GRANT EXECUTE ON FUNCTION public.authority_register_machine(text,text,text,text,text,text,text,text,text,inet) TO machine_operator;
GRANT SELECT ON public.authority_machine_grants TO management_writer;
GRANT UPDATE(login_ns,sync_ns,meta_ns) ON public.authority_machines TO management_writer;
```

The writer checks the certificate again on reconnect. Signed posture metadata must refer to the current login and advance its own replay counter after Sync. Remote jobs and host-management privileges are disabled for routing machines.

The machine operator is trusted across this writer. Give each independent site its own scoped deployment and service identity. Grant no direct account, peer, session-clock or proof-floor updates to that role. Keep its PostgreSQL credentials off the issuer and endpoints.

Use a private [service file](../../../examples/pki/pg_service.conf.example) at `~/.pg_service.conf` containing only the `[nb-tunnel]` service. For multiple sites supply `--service-file /absolute/path/site.conf` before the command. Protect the file and TLS client key with mode 0600. Only verified TCP TLS to the writer is allowed. An optional absolute `passfile` path can supply a password outside the command line. The client validates the selected service once and forwards those connection fields to a clean psql process. Inspect status before retrying a timed-out operation.

## Commission each site

1. On an offline issuer, choose the site identifier and create a fresh issuer directory. For the optional portal, use the fixed path and dedicated account below. Retain the printed CA DER SHA-256 and a protected backup of this issuer. Save the public `ca.pem` separately. Never distribute `ca.key` or `form.key`.

   ```sh
   umask 077
   nb-cert init /srv/issuers/oak oak
   ```

2. Create a dedicated Linux client profile using the standard profile workflow. Stop the peer during enrollment. As its owner, run the following with the actual absolute profile filename. The command requires an existing 0600 profile and matching 0600 identity receipt. It prints only the three public TOML fields for the operator's machine profile.

   ```sh
   netbranch profile machine-public /etc/netbranch/config.json
   ```

   Use the displayed `peer_key` as `wireguard_public_key` below. Keep the WireGuard identity, Signal authentication key and OpenSSH Ed25519 identity separate from the certificate key. Use a lowercase DNS label as its common name. The endpoint creates its own Ed25519 key and prints the CSR digest.

   ```sh
   install -d -m 0700 /etc/netbranch/machines
   device=$(nb-tunnel device-path "$wireguard_public_key") || exit 1
   nb-cert request "$device" oak-a
   (umask 077 && set -C && printf '%s\n' 'https://management.example' > "$device/management.origin")
   ```

   Create `management.origin` as the daemon UID with mode 0600. Replace the example with the exact trusted HTTPS Management origin, including the port if needed. Use no path or trailing slash. Verify that the same origin appears in the approved Management profile before attempting a connection.

   The directory name is the lowercase SHA-256 of the raw 32-byte WireGuard public key. Use the daemon's service UID. The profile must remain free of human tokens. Transfer only `request.pem` to the issuer through an authenticated channel. Compare the request digest and expected peer identity independently before authorizing it.

3. On the issuer, stage the request and check the printed digest against the endpoint. Sign using either the web pane or the terminal. The request ID identifies a single issue operation. Inspect `list` before retrying an interrupted action.

   ```sh
   issuer=/srv/issuers/oak
   request_id=$(nb-cert stage "$issuer" oak-a /srv/inbox/oak-a.pem) || exit 1
   printf '%s\n' "$request_id"
   # Continue after independent review.
   nb-cert sign "$issuer" oak-a /srv/inbox/oak-a.pem
   nb-cert pin "$issuer" "$request_id"
   nb-cert list "$issuer"
   ```

   The site CA is valid for 3650 days. Leaves have 90 days of validity, clientAuth only and the URI `urn:netbranch:machine:oak:oak-a`. The issuer rejects a leaf that would outlive it. Transfer the public `ca.pem` and `$request_id.pem` to the endpoint. Send the approved CA PEM and the two lowercase DER SHA-256 pins to the operator. `pin` prints the leaf pin on standard output and the site and peer on standard error.

4. Verify the CA fingerprint through the independent operator channel. Install the certificate on the peer. Confirm the printed leaf fingerprint matches the issuer pin. The install refuses an unexpected authority, key, identity, purpose or validity period and never overwrites a leaf.

   ```sh
   nb-cert install "$device" /srv/inbox/ca.pem "$ca_sha256" /srv/inbox/oak-a.pem
   ```

5. On the provisioning station create a 0600 copy of [machine.example.toml](../../../examples/pki/machine.example.toml). Supply the exact public identities, absolute CA path, reviewed unused peer ID and a free IPv4 address in that account's overlay. Keep one allocation record for the rack, DNS and NetBranch. The account owns the address space. Network, broadcast and the resolver immediately below broadcast are reserved.

   ```sh
   nb-tunnel check /srv/provision/oak-a.toml
   nb-tunnel create /srv/provision/oak-a.toml
   nb-tunnel status peer-id
   ```

   `create` inserts the peer and grant atomically. For an existing dedicated unowned peer, omit `ip` and use `enrol` instead. Existing names, keys, account and address eligibility must match. Human, browser, proxy, temporary, SSH-enabled or unapproved identities cannot become machine peers. A rejected operation leaves no partial peer behind.

6. Confirm the grant is disabled, configure the intended route groups, ACLs and DNS through Management, and explicitly enable it with the observed generation. Replace the example peer ID and generation each time. Start the daemon and run `netbranch up --management-url https://management.example` with that exact approved origin. A machine supplies its certificate proof without a human identity. Check its active stream and verify the rack's route and DNS independently. Repeat for B with a distinct identity.

   ```sh
   nb-tunnel enable peer-id 1
   nb-tunnel status peer-id
   nb-tunnel disable peer-id 2
   ```

   A status row shows the grant and last accepted session timestamps. It cannot establish current connectivity. A stale generation fails. Every administrative change clears the accepted session, advances the replay floor and queues an account map refresh. A peer disconnected from Management can retain a previously installed map. For immediate isolation fence the endpoint and enforce withdrawal at reachable peers and upstream network controls.

## Rotation and rollback

Stop the affected peer and disable its grant. Preserve the old protected directory for controlled rollback. For every rotation, generate a fresh request for the same name and create a new mode 0600 `management.origin` in the replacement directory. Run these commands as the daemon UID. Recheck the exact approved HTTPS origin, including any port, and substitute it below without a path or trailing slash.

```sh
replacement="${device:?}.next"
nb-cert request "$replacement" oak-a || exit 1
(umask 077 && set -C && printf '%s\n' 'https://management.example' > "$replacement/management.origin") || exit 1
```

Repeat the signing and verification steps above, installing the new leaf in `"$replacement"`. Update only `leaf_sha256` in the operator profile. Run `nb-tunnel rotate /srv/provision/oak-a.toml GENERATION` while disabled. Switch the stopped peer's directory, then enable with the next generation and reconnect. Confirm live traffic and record retirement of the old request with `nb-cert retire SITE_DIRECTORY OLD_REQUEST_SHA256`. Local retirement is an inventory action. The Management pin change and network withdrawal enforce the operational decision.

If validation fails, leave the grant disabled. Restore a still-approved predecessor by a new forward rotation and restore its matching endpoint directory before enabling. Never rewind generations. Changing an issuer, WireGuard key or account requires separate commissioning. During an application rollback disable and isolate machine peers first, drain the new replicas and use the pre-migration restore plan. Do not downgrade a live mixed fleet.

## Optional certificate portal

Use a dedicated issuer host and private service UID. The process has signing authority. Keep unrelated scripts, accounts and network access off that host. Configure a private Apache instance with mod_ssl, mod_alias, mod_authz_core and CGI support. Use [the dedicated instance configuration](../../../examples/pki/apache.conf), [TLS virtual host](../../../examples/pki/portal-apache.conf.example) and [service unit](nb-cert-portal.service). The portal requires `apache2-bin`. Install the CGI executable as root at `/usr/local/libexec/nb-cert-portal`. Create an unprivileged `nbissuer` system user and group dedicated to this service. Install the following files as root on the issuer.

```sh
install -d -o root -g nbissuer -m 0750 /etc/nb-cert-portal /etc/nb-cert-portal/empty
install -o root -g nbissuer -m 0640 examples/pki/apache.conf /etc/nb-cert-portal/apache.conf
install -o root -g nbissuer -m 0640 examples/pki/portal-apache.conf.example /etc/nb-cert-portal/portal-apache.conf
install -m 0644 tools/pki/nb-cert/nb-cert-portal.service /etc/systemd/system/nb-cert-portal.service
systemctl daemon-reload
```

Replace the example server name in both configuration files. Keep the listener loopback-only. Install the HTTPS certificate chain, separate server key, trusted operator issuer and current CRL at the four paths specified in the virtual host, root-owned and readable only by root and the dedicated group. The service must enforce client verification with a separate operator trust root and current CRL. Use the enrolled HTTPS hostname and an authenticated private path to the listener. Do not accept certificate metadata from forwarded request headers.

For a new portal issuer, initialize a fresh directory under a trusted parent as root. Retain the printed CA pin. Delegate only this issuer directory to the service account. Pin one separately approved operator client certificate and the exact browser authority. Replace the operator binding on revocation or reassignment. For an existing issuer, stop the service, verify the backup and restore the complete approved directory instead of initializing another CA.

```sh
set -euo pipefail
umask 077
test -d /var/lib/netbranch || install -d -m 0755 /var/lib/netbranch
nb-cert init /var/lib/netbranch/nb-cert-portal oak
cd /var/lib/netbranch/nb-cert-portal
printf '%s\n' 'issuer.example.test:9443' > portal.host
openssl x509 -in /srv/enrolled/operator.pem -outform DER | sha256sum | cut -d' ' -f1 > operator.sha256
chown nbissuer:nbissuer ca.key ca.pem form.key portal.host operator.sha256 .
```

Check the server configuration before enabling. After provisioning run `systemctl start nb-cert-portal.service` and review its status and `/var/log/nb-cert-portal/error.log`. Enable it at boot only after validating both successful and refused access. Open `https://issuer.example.test:9443/nb-cert-portal` with the pinned operator certificate. Review the site, peer and CSR fingerprint before signing a staged request. The pane shows public certificate PEM and expiry. It cannot export private keys or grant tunnel access. Protect the CGI error log containing operator fingerprints and committed action records. Keep the issuer CLI-only when the separate HTTPS service cannot be qualified.

## Tests

Build on the host. In a disposable Ubuntu 26.04 or Debian 13 QEMU guest, stage `tests/pki/`, `examples/pki/`, `tools/pki/nb-cert/nb-tunnel` and both binaries in `tools/pki/nb-cert/build/`. Retain this relative structure. Run `bash tests/pki/test.sh` from the staged root as guest root. The script checks a real issuer and peer, CGI requests with supplied TLS metadata, refusal paths and CLI statement generation. For the independent HTTPS test, install the two native programs, apache2-bin, Python 3 and OpenSSL in a fresh loopback-only guest. Run `python3 -IB tests/pki/test-https.py` from the staged root. This uses a native TLS client and the real CGI handler. On another fresh systemd guest, add the dedicated `nbissuer` account and group, install the service unit, retain `examples/pki/apache.conf`, and run `python3 -IB tests/pki/test-https.py --systemd` to exercise the actual service. Both tests create and remove disposable issuer directories and require the loopback interface to be the only network interface. Browser layout remains a separate check.

Separately run `python3 -IB tests/pki/test-postgres.py /path/to/postgresql-17/bin` as an unprivileged guest test user. The test creates a dedicated temporary TLS cluster on loopback with Unix listeners disabled. It applies the migration over a minimal fixture of the existing Management tables, uses separate identities and checks admission, privilege boundaries, replay fencing, live map membership, rollback and persistence after restart. Full Management and rack qualification require the actual deployment.
