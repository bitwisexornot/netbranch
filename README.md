<!-- README.md|README.md|rev 6.0.9 -->
# NetBranch 6.0.0

**Install from one TOML.** Choose the [Central](examples/installers/install.toml), [agent](examples/installers/install-join.toml) or [gateway](examples/installers/install-entry.toml) master. The [installation TOML runbook](docs/INSTALLATION-TOML.md) covers `check-master`, `expand`, `verify-master` and `install-master`, including the optional companion and branch handoff. Use the [render inventory](docs/installation/configuration-render.tsv) to review destinations and access. `./setup uuidv8` generates new identifiers on demand. Existing enrollment identifiers stay with their issuers.

**Set up Ubuntu 26.04.** From the root of a reviewed checkout, run `./setup` in a terminal as an ordinary user with sudo access. Run `./setup --help` for the inputs even before building. The [setup runbook](SETUP_RUNBOOK.md) explains the TOML settings for each role and how to verify or resume an installation. For a new host, [get the source and start the guide](#build-and-install-from-source).

**NetBranch is an independently maintained fork of [NetBird](https://github.com/netbirdio/netbird).**
It started from [NetBird v0.85.1](docs/governance/licenses-v0.85.1.md).
The version numbers, installation steps and enrollment protocol below
apply to NetBranch. See [Source and licenses](#source-and-licenses) for
upstream credits and the licenses that apply to each component.

NetBranch gives approved workstations and servers a private IPv4 network
across sites. A user can open an existing application, connect to a server
by its private name and reach an authorized branch LAN without configuring
a separate VPN for each application. The server can keep its listener off
the public Internet. A Linux gateway can extend access to a device that
cannot run the agent itself.

For example, an engineer signs in on an unlocked workstation and connects
to `build.nb.connect.example.org` using an ordinary SSH client. The Linux
agent resolves the name from the current network map and sends traffic over
WireGuard. The SSH server still checks the user's key and account. When the
engineer locks the workstation, the agent withdraws that workstation's
NetBranch access. The unattended build server keeps its own enrollment.

**Check the default before enrolling devices.** The coordinator creates
a network named **Private** in `100.64.0.0/10`. The default `all_to_all = true`
permits bidirectional connectivity among enrolled peers at the network
policy level. Host controls can restrict it further. With this policy off,
the v6 coordinator returns the device's own entry and no remote peers.
Group labels organize the inventory. Only the All policy controls peer
connectivity in v6. Publishing a site LAN requires a separate grant.
Check every host for overlapping carrier or VPN routes before deployment.

[Version 6.0.0](VERSION) introduces a source installer and a separate
coordinator protocol. The primary installation target is **Ubuntu Server
26.04 LTS amd64 with systemd**. Pair the coordinator with the WAVE site
that authorizes the deployment. Start with a clean, reviewed Git revision.
The Linux agent uses systemd, logind for attended sessions, kernel WireGuard
and nftables. The desktop and mobile application trees have separate build
and enrollment contracts.

[Choose a role](#choose-the-network-profile) · [Install from source](#build-and-install-from-source) · [Check access](#check-the-active-map) · [Recover a deployment](#operate-and-recover)

## What applications gain

An ordinary application can ask the operating system to resolve a name
and open a socket. Getting packets to a private address at another site
also requires a route, a trusted remote endpoint and a way to withdraw
that route when access changes. NetBranch coordinates those decisions
for the host. Applications can continue using their existing protocols.

| Need | What NetBranch adds | What the host or application still owns |
| --- | --- | --- |
| Reach a private service | A stable peer assignment, a private name and an encrypted route across changing network paths. | Service binding, listener policy, TLS certificates and account permissions. |
| Share a workstation | An attended enrollment tied to the active local login and a firewall rule for that user's outbound traffic. | OS accounts, logind, screen locking and application isolation. |
| Run a service without a logged-in user | A one-use invitation and a machine identity that can renew its lease after restart. | Service startup, patching, secret protection and backups. |
| Connect a branch | A numbered subnet, a gateway grant and independently scoped DNS updates. Several LAN services can share the gateway. | LAN addressing, return paths, internal firewalls and authentication at each destination. |
| Remove access | A central withdrawal changes subsequent peer maps. Local deadlines bound stale permissions on a disconnected Linux endpoint. | Revoking application credentials and ending sessions that remain reachable by other networks. |

NetBranch manages network reachability. A local administrator still
controls the kernel, routes and agent files. The attended policy applies
to a Unix user, so two programs running as that user can use the same
authorized path. Keep endpoint hardening and application authorization
in place. Use a dedicated machine enrollment for inbound services.

## Start here

| Task | Guide |
| --- | --- |
| Configure and deploy a coordinator or endpoint | [C++20 installer](installers/native/netbranch-install/README.md) and [installation sequence](installers/README.md) |
| Find inputs, generated files and permissions | [Configuration inventory](installers/native/netbranch-install/CONFIGURATION.md) and [examples](examples/installers/README.md) |
| Prepare Management, pair WAVE and approve devices | [Coordinator](management/server/mesh/v6/README.md) and [browser client](management/server/mesh/browser/README.md) |
| Reserve a branch, import its inventory or check DNS | [Central sites](docs/installation/central-sites.md) and [generated files](examples/installers/generated/README.md) |
| Allow the required listeners and verify HTTPS ownership | [Packages and central firewall](installers/native/FIREWALL.md) |
| Start a local session, check a gateway or retire an endpoint | [Linux client](client/README.md) and [agent runbook](client/internal/meshagent/v6/README.md) |
| Build the Android VPN and resume browser approval | [Android v6 application](client/android/app-integration/v6/README.md) and [mobile Go binding](client/android/mobilejoin/) |
| Trace an IPv4 route, private peer name or fallback path | [Transport and split DNS](client/internal/meshagent/v6/TRANSPORT.md) |
| Build, test or inspect the repository | [Development](CONTRIBUTING.md), [QEMU lab](tests/labs/README.md) and [source map](#repository-map) |

## How a connection works

### 1. Separate identity, policy and traffic

An administrator pairs the NetBranch coordinator with an approved WAVE
issuer. WAVE verifies the person or the site's entitlement. NetBranch
owns device registrations, addresses, policy and delivery records in its
own PostgreSQL database. The coordinator sends each agent a **map**, a
time-limited description of the local identity, permitted peers, public
keys, endpoints and authorized site routes.

```mermaid
flowchart TD
    I["WAVE issuer"] -->|Authorization| M["NetBranch Management"]
    M <-->|State and receipts| P["PostgreSQL writer"]
    M -->|Workstation map| W["Workstation agent"]
    M -->|Server map| S["Server agent"]
    W <-->|WireGuard traffic| S
```

The agents carry application traffic between the endpoints. Management
can change which peers appear in a map without forwarding the application's
payload. A coordinator host needs its own companion agent to participate
as a peer.

### 2. Enroll a user or a machine

```mermaid
flowchart TD
    R{"Endpoint role"}
    R -->|Human| H["Check the code in WAVE"]
    R -->|Machine| M["Redeem a machine invitation"]
    H --> G["Management checks eligibility"]
    M --> G
    G -->|Approved| A["Apply and acknowledge the map"]
    G -->|Denied| X["No new lease"]
```

- **Human enrollment.** The browser handles WAVE sign-in. The agent
  uses its original device key to collect the result. Compare the device
  label and displayed code before granting access. Closing the browser
  after approval leaves the Linux agent responsible for checking the
  active local session.
- **Machine enrollment.** An unused invitation expires after 24 hours.
  Management records its digest and commits redemption, the device
  registration and address assignment together. If a reply is lost, the
  original installation can recover the receipt using its original key.
  Copying the invitation to a second server cannot give it the first
  server's registration.
- **Delivery.** Management records the map generation and a device-specific
  serial. An agent acknowledges whether it applied the map. The distinction
  matters when an operator has approved a change but a device still reports
  the previous state. See the [device protocol](shared/management/proto/netbranch_v6.proto)
  and [lease implementation](management/server/mesh/v6/lease.go).

If the cached authorization reaches its 60-second limit while a lease
request waits for the network lock, Management releases the lock and
checks authorization again. It retries issuance once within the original
request deadline. An expired user grant or a revoked enrollment still
blocks renewal. The retry preserves the device identity and peer key.

### 3. Select a Linux transport

```mermaid
flowchart TD
    D{"Direct UDP working?"}
    D -->|Yes| U["Keep the direct path"]
    D -->|No| I{"IPv4 ICE working?"}
    I -->|Yes| P["Use the negotiated UDP path"]
    I -->|No| R["Try Relay over secure WebSocket"]
```

The Linux agent starts with the peer's published endpoint. Signal carries
negotiation messages and STUN helps the peers discover reachable IPv4
addresses. When peer-to-peer UDP is unavailable, Relay forwards WireGuard
ciphertext. A usable ICE path can take over from Relay. The permitted peer
keys and routes come from Management throughout. A successful connection
to Signal or Relay alone grants no access to a peer.

Direct traffic can continue during a Signal or Relay interruption while
the map remains valid. A relayed connection depends on both peers reaching
the same active Relay. The [Android application](client/android/app-integration/v6/README.md)
requires reachable direct IPv4 endpoints and does not provide the Linux
agent's ICE, Relay, local DNS or gateway features.

### 4. Extend the connection to a numbered LAN

```mermaid
sequenceDiagram
    participant A as Approved peer
    participant G as Site 2 gateway
    participant S as LAN service
    A->>G: WireGuard packet for 172.16.2.252
    G->>S: Source translated to 172.16.2.254
    S-->>G: Reply to 172.16.2.254
    G-->>A: Tracked reply over WireGuard
```

The gateway accepts a site-specific invitation, confirms that it owns the
assigned `.254/24` LAN interface and forwards approved connections. Remote
agents install the site's `/24` only while the grant is active. Linux
checks IPv4 routes across routing tables before applying the map and
reconciles its own routes in the main table. A matching LAN with a
directly connected kernel route stays local. An overlapping VPN or policy route can prevent
activation, including a more specific host route inside the advertised LAN.

WireGuard protects the path to the gateway. The server on the LAN sees
the gateway's translated address. Use end-to-end application authentication
and encryption when the service needs to identify the originating user or
protect the remaining LAN hop. Withdrawing a site route can stop forwarding
while leaving the gateway enrolled as an ordinary machine.

## Access controls and administration

| Boundary | How v6 enforces it | Operator responsibility |
| --- | --- | --- |
| Browser and issuer | The [browser client](management/server/mesh/browser/README.md) checks the approved origin, callback, state and grant scope. It uses PKCE for the authorization code exchange. | Protect the pairing file. Keep callback parameters, cookies, invitations and credentials out of logs. |
| Device and coordinator | The device verifies the HTTPS origin and pins the network ID and Management key. Private RPCs carry encrypted requests and replies tied to one-use challenges. | Protect the host's agent state. Give each installation a separate device identity. |
| Administration and inventory | Site Manager separates `network.read` from `network.manage`. Web changes require an active management grant and a matching revision. | Grant inventory access to observers. Review the new state after a revision conflict. |
| Network and DNS | Peer names come from authorized maps. PowerDNS owns the site records. Each site's TSIG update key covers its dynamic forward and reverse zones. | Keep update keys separate from peer credentials. Keep the shared parent zone outside the site's update grant. |
| Database and keys | A migration owner applies the schema. A restricted service login handles runtime data. The coordinator uses distinct keys for protecting stored grants, Management messages and transport tickets. | Back up the database and protect the matching keys separately. Keep migration credentials out of the service account. |

In the [v6 administration API](management/server/mesh/v6/openapi.json),
creating an invitation, sharing a route, enabling all-peer access or
requesting promotion requires multifactor authentication within the past
hour. The operator can complete an additional check in the same browser
tab. An approval draft lasts up to 30 minutes. Administrative sessions
expire after two hours idle or twelve hours total, subject to an earlier
grant expiry.

Use the operation ID to reconcile an uncertain result with
`GET /api/v6/operations/{id}`. The receipt identifies the committed change
for that operator. Review `GET /api/v6/peers` for the latest delivery
result and verify the service from the intended endpoint. These checks
answer separate questions about policy, installation and reachability.

## Choose the network profile

| Host | Installer selection | Activation |
| --- | --- | --- |
| Central A | `central`, site 0 | Commission the first network and register the approved issuer. Bind local DNS at `172.16.0.254` when enabled. |
| Central B | `central`, site 1 | Use the same approved origins, securely transferred identity material and a common fenced database writer. DNS uses `172.16.1.254`. |
| Attended Linux host | `join`, human | Enter the HTTPS coordinator origin. Run `netbranch up` from an unlocked local session and confirm the label and code at WAVE sign-in. |
| Android application | Separate v6 application build | Enter the coordinator origin, grant VPN permission and check the code in the system browser. This client uses direct IPv4 peer endpoints. Android builds and device tests are outside Ubuntu qualification. |
| Unattended Linux host | `join`, machine | Leave the guided origin blank and supply the server invitation when prompted. The installer reads the coordinator origin from the invitation. |
| Site gateway | `join`, machine with `gateway_site` | Request an invitation bound to the assigned site. Select that number on the host with its local `172.16.N.254/24` interface. |
| Peer on a central host | `install /root/join.toml --companion` after the central installation | Use a separate join recipe and enrollment. The local agent and coordinator each have their own release receipt. |

The overlay is independent of site LANs. Site numbers 0 and 1 are reserved
for the central locations. A branch receives a number from 2 through 254,
its `172.16.N.0/24` subnet and a scoped DNS update key. Reserve .252 for
PostgreSQL, .253 for Unbound and .254 for the site gateway. Dynamic DHCP
uses .100 through .199. An enrolled service uses a fixed name such as
`2.waveaudio.wave.lan`. Dynamic hostnames are scoped to `dhcp2.wave.lan`.
Only the assigned gateway may own .254. At sites 0 and 1, that address
already belongs to the central DNS host. A second machine must never claim
it. Keep a reviewed central return route when the central host is not a
gateway agent.

The gateway role is opt-in. Ordinary workstations and servers keep
`gateway_site = -1` in the recipe. Ensure the authority can receive DNS
updates over the intended route before enabling DHCP.

## Prepare the deployment

1. Choose exact HTTPS origins such as `https://login.example.org` for WAVE
   and `https://connect.example.org` for NetBranch. Replace these reserved
   examples with your DNS names. The issuer administrator approves the
   pair and supplies a private `wave.link` file. Keep the [WAVE
   deployment](https://github.com/bitwisexornot/WAVE_Platform) separate.
2. Prepare a dedicated PostgreSQL 17.11 or newer 17.x Management database
   and trusted server CA. Use a separate migration owner and a restricted
   login with CONNECT and inherited membership in `mesh_v6_runtime`.
   Give PowerDNS its own database and user on the writer. Keep WAVE
   identity storage separate from both. Follow the [role requirements](management/server/mesh/v6/README.md#database-and-identity-boundary).
3. Choose one HTTPS owner. Automatic mode builds Caddy 2.11.9 from
   pinned source and uses ZeroSSL ACME with your email, EAB ID and HMAC.
   Existing-proxy mode leaves the public listener with its current owner.
   Check HTTP, HTTPS, gRPC forwarding and DNS reachability before pairing.
4. Reserve the central LAN address before enabling PowerDNS. Assign each
   agent a stable **local** IPv4 endpoint outside the overlay. The guided
   default uses the outbound interface address and UDP 51820. Set the
   address explicitly on a multi-homed host or one without a default route.
   Permit TCP 443 and UDP 3478 to the coordinator. Direct paths also need
   the chosen UDP port or ICE's ephemeral UDP traffic between hosts.
   Check the [ingress and firewall contract](installers/native/FIREWALL.md).
5. For two central servers, keep one trusted ingress origin. Route both
   peers to the same active Signal and Relay services. Use the same
   transport signing identity on the central pair, one fenced PostgreSQL
   writer and the shared PowerDNS database. A standby needs its own tested
   ingress and promotion procedure. A central installation alone provides
   no local WireGuard endpoint.

## Build and install from source

Install Git and CA certificates if absent. Use a checkout writable only
by the trusted build user. Compare `git rev-parse HEAD` with the reviewed
commit before executing any installer code. Run bootstrap as the
ordinary build user. It requests sudo for missing Ubuntu prerequisites.

```bash
sudo apt-get -o Acquire::ForceIPv4=true update
sudo apt-get -o Acquire::ForceIPv4=true install --no-install-recommends git ca-certificates
git clone https://github.com/bitwisexornot/netbranch.git
cd netbranch
git rev-parse HEAD
```

**For a guided installation**, run one command from the reviewed checkout as an ordinary user in a terminal.

```bash
./setup
```

Choose `central` for the coordinator, `join` for a workstation or server, or `companion` for an agent on a coordinator. Use `status` to inspect the primary installation. The [guide](installers/native/netbranch-install/README.md#guided-installation) offers to build a missing installer, checks the existing installation, suggests a private recipe and asks for missing inputs. Review the plan. Type `install` to build and activate, or press Enter to leave the recipe ready for later. For a reviewed staged build, type `release`, enter its directory, then confirm with `install`. Type `?` at a guide prompt for help or `q` to stop.

**For scripted deployment**, build once as the ordinary user.
Choose the central host or endpoint recipe on each machine. On the first
central host, prepare the protected recipe and review the printed plan.

```bash
./setup build
sudo ./setup prepare central /root/central.toml
```

`prepare` asks for missing answers, checks a private trial render and
publishes the recipe only after planning succeeds. It leaves services
unchanged. Use a private root-owned directory, keep the 0600 TOML and
enrollment files together and check the selected issuer, network policy,
ports and dependencies. For a saved recipe with a `role` field, use
`sudo ./setup plan /root/central.toml` for a read-only review. To retain a
private preview, use `sudo ./setup render /root/central.toml /root/central-preview`
with a new destination. Both actions are optional.

For an offline build use `./setup build --offline` with the pinned header
and packages present. Configure the [offline application sources](installers/native/netbranch-install/README.md#3-prepare-offline-inputs-when-needed)
in the recipe separately. Run `./setup --help` for the individual commands.
Existing named options remain available through the native installer.

Once the plan is approved, issue **one installation command**. The
`install` action selects the role declared in the file, checks those
inputs again and verifies service health without prompting.

```bash
sudo ./setup install /root/central.toml
```

The installer generates UUIDs, key material, TOML profiles, units and
service settings from the answers. Provide issued files and credentials
as received. The first live installation builds from source and stages
binaries under `/netbranch-build/releases` and private host data under
`/netbranch-build/transactions` while activation is in progress. The installer
creates dedicated service accounts and validates the staged runtime
before deploying to `/usr/local/libexec/netbranch` and `/etc/netbranch`.
System packages supply prerequisites. No prebuilt NetBranch installer
package is needed.

**Browser access.** Open [Site Manager](management/server/mesh/v6/README.md#use-site-manager) at the registered coordinator origin. Choose **View inventory only** to check enrolled devices and gateway sites, or **Sign in with WAVE** to manage peer access and server invitations. Both require WAVE approval. The dark console includes a responsive menu and uses local styles. A server with a one-use invitation can join from the terminal. On a configured LAN, `https://nb-auth.lan/` redirects to the registered Site Manager. Keep its registered origin in the recipe.

To offer [optional browser shortcuts](examples/installers/private-entry/README.md), run `./setup entry --help` on the separate gateway. Specify the manager URL, LAN hostname and private address in [the entry configuration](examples/installers/private-entry/entry.toml) at `/etc/nb-auth/entry.toml`. For public access, add the public DNS name, assigned IP address, receiving interface and optional port. After DNS and certificate preparation, run `sudo ./setup entry install` once. The public shortcut starts closed and defaults to TCP 9443. Use `sudo ./setup entry open`, `sudo ./setup entry status` and `sudo ./setup entry close` to control it. Clients still need HTTPS access to both registered origins.

Check the receipt separately when diagnosing deployment. A local readiness
response verifies the registered network and writer. Complete
[WAVE sign-in and peer checks](installers/native/netbranch-install/README.md#verify-the-wave-connection)
to confirm the public path and an actual authorization.

```bash
sudo ./setup status --json
curl --fail http://127.0.0.1:33080/readyz
```

## Bring the first site online

1. Confirm Management readiness and public HTTPS through the selected
   proxy. A local readiness check alone cannot establish end-to-end access.
2. On A, pass a completed [site request](examples/installers/site-request.toml)
   to `reserve-site`. Deliver `lan.toml` and `tsig.key` privately to the
   WAVE host at the same absolute paths. From the WAVE checkout, stage
   the reservation with `sudo ./setup stage /root/site.toml /root/cedar/lan.toml`.
   Return only `/root/site.lan/hosts.json` to the reserved directory on A.
3. Run `enroll-site` on A. Send the resulting `hosts.tsv` back to WAVE
   for comparison before applying host fallback and activating DHCP and
   Unbound. An initial central site uses `enroll-central` with its own
   private inventory directory in place of branch reservation.

```bash
# On A, before provisioning the branch
sudo ./setup reserve-site /root/central.toml /root/cedar.toml
# On A, after receiving the branch inventory
sudo ./setup enroll-site /root/central.toml /root/cedar.toml
```

For a server, select **Invite server** in Site Manager, leave **Gateway
site** blank and choose **Create server invitation**, or use the local
coordinator command below. Transfer the resulting private file once.
For a workstation, use the browser flow directly.

```bash
sudo /usr/local/libexec/netbranch/netbranch-mesh invite-v6 \
  --config /etc/netbranch/central.toml --output /root/build.invite
```

For an authorized site gateway, enter the assigned **Gateway site** in
Site Manager or issue the site-bound invitation below. Use only one method. This example uses the already assigned
site 2. Check that the gateway owns `172.16.2.254/24`, use the matching
invitation and select `2` when prompted. A site reservation and a gateway
invitation are separate operations. The reservation allocates addresses
and DNS. The invitation authorizes the gateway role. Use a WireGuard
endpoint outside the site LAN. Forwarded traffic reaches the site with
the source address of the gateway, so preserve access control at the
service level. See the [routing checks](installers/native/netbranch-install/README.md#4-stage-or-activate).

```bash
sudo /usr/local/libexec/netbranch/netbranch-mesh invite-v6 \
  --config /etc/netbranch/central.toml --output /root/site-2.invite --site 2
```

## Activate an endpoint

Use a reviewed NetBranch checkout on the endpoint. A `join` recipe selects
one of two enrollment paths. Enter the coordinator origin for a workstation
or provide the issued invitation for a server. Keep the generated
`/etc/netbranch/agent.toml` and its state directory on this one host.

```bash
./setup build
sudo ./setup prepare join /root/join.toml
```

Review the plan. Choose **one** activation command according to the existing installation.

| Host | Command |
| --- | --- |
| Ordinary endpoint or gateway | `sudo ./setup install /root/join.toml` |
| Already commissioned central host | `sudo ./setup install /root/join.toml --companion` |

### Workstation

The installer starts the service. Sign in locally to an unlocked console,
X11 or Wayland session. As that user, run the following commands in order.
Finish the approval before checking status.

```bash
netbranch doctor
netbranch up
netbranch status
netbranch status --json
ip -4 route show dev netbranch6
```

A graphical session can open the review page through `xdg-open`. A console
prints the address. Verify the device name and displayed code before
accepting. The tab may close after approval. No browser heartbeat or
personal TOML is needed. The daemon checks the caller's Unix credentials
and logind session and retains ownership of the device keys.

Locking, suspending, switching away or ending the session withdraws access.
Run `netbranch up` when the session is active again. A different login
needs its own approval. `netbranch down` disconnects locally.
`netbranch logout` retires the registration and starts grant revocation.
SSH sessions cannot control the foreground enrollment. The attended
firewall restricts locally initiated overlay traffic to the active UID.
Use a machine role for inbound application services.

### Server or gateway

The service uses its private invitation on first enrollment. A durable
receipt lets that machine reconnect after the unused-invitation lifetime
of 24 hours. For a gateway, verify the remote LAN from another approved
host and check the return path to a real service.

```bash
sudo /usr/local/libexec/netbranch/netbranch-mesh-agent \
  -action status-v6 -config /etc/netbranch/agent.toml
ip -4 route show dev netbranch6
sudo nft list table ip netbranch_lease
```

### Check the active map

| Check | Expected result |
| --- | --- |
| Address and routes | Each allowed peer has a /32. An authorized gateway adds a site /24. The agent leaves Internet default routes alone. |
| Peer DNS | A label such as `build` becomes `build.nb.connect.example.org` with the example coordinator. A local resolver on `100.127.255.254` answers for authorized peers and the current device. |
| Site DNS | PowerDNS holds numbered service records such as `2.postgresql.wave.lan`. Unbound, Kea and the WAVE workstation kit handle their own site configuration. |
| Path | In the agent journal, `path=direct`, `path=ice4` or `path=relay` identifies observed WireGuard receive activity. Verify traffic in both directions. |
| Withdrawal | Removed peers lose their routes and peer DNS entries. A brief management outage cannot extend an existing lease. Denial or expiry closes the affected path. |

With systemd-resolved the agent requests a route-only DNS suffix. Hosts
using another resolver need an equivalent local rule. Follow the
[transport procedure](client/internal/meshagent/v6/TRANSPORT.md) for
resolver setup and packet-path diagnostics. A peer label alone grants
no service authorization.

## Operate and recover

### Determine where access stopped

| Observation | What to check next |
| --- | --- |
| The coordinator process is running | `/healthz` tests process liveness. `/readyz` also checks the registered network, policy and writable database. Verify the public HTTPS path and issuer separately. |
| The administrator saved a change | Check the operation receipt and the peer's applied generation. A committed policy can precede delivery. |
| The peer has a map but the service is unreachable | Inspect the active UID, selected route, current map, peer name and journal. Confirm the destination firewall, listener and application login. |
| Peer names resolve but numbered site names fail | Check the site's Unbound forwarding, both authoritative servers and the site's signed DNS update path. |
| A connection stops after a central outage | Check lease expiry and issuer availability. A valid route cannot renew its own authorization. |

### Understand the availability limits

A v6 map lasts **at most ten minutes**. The coordinator normally schedules
refresh after two minutes and shortens that interval for earlier deadlines.
An agent that receives a withdrawal removes the affected route. When
Management is unreachable, a previously accepted map can remain usable
only within its existing lifetime. The Linux firewall uses timed sets to
bound access even if the daemon stops processing updates. A disconnected
peer can miss a withdrawal until its lease expires.

For two central sites, keep a stable public origin and a single writable
database endpoint for each shared store. The promotion operation records
`awaiting_fence`. A database operator must prevent the former writer from
accepting writes and verify the successor. Plan for agents to reconnect
and for Relay streams to be established again after a service move.

```mermaid
flowchart TD
    F["Quiesce writes and verify replica replay"] --> A["Fence the former writer"]
    A --> B{"Successor safe to promote?"}
    B -->|No| H["Keep writes stopped and reconcile"]
    B -->|Yes| P["Promote and switch the writer endpoint"]
    P --> V["Check readiness, DNS and fresh peer leases"]
```

### Routine actions and recovery

- **Verify traffic.** Check the active lease, peer routes, DNS and a real
  service from the intended peer. Test the reverse direction separately.
  The agent withdraws stale network state on loss of authorization.
- **Recover an interrupted installation.** Run `sudo ./setup status --json` and
  inspect the affected systemd unit and its journal. Preserve the receipt,
  enrollment files, staged release and service state. For an interrupted
  activation, use `sudo ./setup resume-install /root/central.toml` or
  substitute the original endpoint recipe.
  Add `--companion` when operating on the local agent of a central host.
- **Change binaries.** Stage a reviewed checkout for the same role and
  use the [upgrade and rollback procedure](installers/README.md#6-replace-or-roll-back-source-built-binaries).
  Protect the previous release and manifest. Binary rollback leaves
  database changes, runtime configuration and device identity in place.
  Migrate and update the coordinator before deploying transport-aware
  agents. Retire a legacy unscoped human enrollment before starting the
  foreground-session service. See the [agent migration steps](client/internal/meshagent/v6/README.md#upgrade-order).
- **Recover a writer.** Quiesce writers, verify replica replay, fence the
  old primary and promote the chosen standby. Confirm the writer endpoint
  and certificate identity, then check Management readiness, authoritative
  updates and renewed peer leases. Two DNS servers alone do not provide
  database failover.
- **Retire a peer.** Stopping its service permits later reconnection.
  Use the agent's [logout procedure](client/internal/meshagent/v6/README.md#operator-actions)
  for permanent retirement.

### Earlier deployments

For v5, use [reviewed migration](installers/native/netbranch-install/MIGRATION.md).
Start with the [migration inventory](examples/installers/migration.toml).
Run `migrate --plan`, resolve conflicts and approve the proposed mapping.
Use `migrate --apply` to stage the reviewed settings in a fresh directory.
An approved branch number must still be available at reservation time.
Keep the original network isolated, pair the destination through a new
link and enroll each identity again. Existing grants and proofs stay
with the original deployment.

| Release family | Compatibility boundary |
| --- | --- |
| 6.x | Source-built Linux coordinator and agent with new stores and a separate v6 device protocol. |
| 5.x | Existing coordinator, station, certificate-request, mobile, device-manager and fleet packages retain their original package versions, database schema and protocol. Keep their deployments separate. There is no in-place v5 conversion. |

## Repository map

| Domain | What lives here |
| --- | --- |
| [client](client/README.md) | Endpoint commands, Linux mesh agent, authentication, routing, firewall, DNS and platform integrations. |
| [management](management/README.md) | Coordinator, browser approval and registration, PostgreSQL storage, peer leases and Site Manager. |
| [services](services/README.md) | Signal, Relay, proxy, upload and Combined service implementations. |
| [shared](shared/README.md) | Wire contracts, peer authentication, generated RPC bindings and shared clients. |
| [libraries](libraries/README.md) | Networking, observability, cryptography and platform helpers. |
| [tools](tools/README.md) and [magefiles](magefiles/) | Development, migration, test reporting and build automation. |
| [installers](installers/README.md) | Native C++20 front end, deployment helpers, systemd integration and release handling. |
| [examples](examples/README.md) | Installer recipes and generated artifacts, lab topologies and policy examples. |
| [tests](tests/README.md) | Installer, integration and QEMU qualification suites. |
| [docs](docs/README.md) and [retired](retired/README.md) | Operation and development guidance, with historical materials retained separately. |
| [third_party](third_party/) and [LICENSES](LICENSES/) | Dependency provenance, license notices and build inputs. |
| [.github](.github/WORKFLOWS.md) and [.githooks](.githooks/) | Repository automation and local checks. |

See the [source migration guide](docs/development/LAYOUT.md) for stable
module roots and changes to Go import paths.

## Release history

Changes appear oldest first. Dates use the UTC merge records. See the
[source comparison](retired/releases/ALTERATIONS.md) for the original
NetBird v0.85.1 baseline.

- **2026-12-13** Imported NetBird, isolated client DNS, added the native installer and QEMU lab, and tested high availability and upgrade recovery. ([#1](https://github.com/bitwisexornot/netbranch/pull/1), [#2](https://github.com/bitwisexornot/netbranch/pull/2), [#3](https://github.com/bitwisexornot/netbranch/pull/3), [#4](https://github.com/bitwisexornot/netbranch/pull/4), [#5](https://github.com/bitwisexornot/netbranch/pull/5), [#6](https://github.com/bitwisexornot/netbranch/pull/6), [#7](https://github.com/bitwisexornot/netbranch/pull/7), [#8](https://github.com/bitwisexornot/netbranch/pull/8), [#9](https://github.com/bitwisexornot/netbranch/pull/9))
- **2026-12-14** Refined Ubuntu installation and remote PostgreSQL TLS. ([#10](https://github.com/bitwisexornot/netbranch/pull/10), [#11](https://github.com/bitwisexornot/netbranch/pull/11))
- **2026-12-15** Added bounded user leases, signed issuer decisions and reproducible protobuf bindings. ([#12](https://github.com/bitwisexornot/netbranch/pull/12), [#13](https://github.com/bitwisexornot/netbranch/pull/13), [#14](https://github.com/bitwisexornot/netbranch/pull/14))
- **2026-12-16** Versions 3.0–4.1 introduced scoped reads, peer-bound sessions and Linux host access policy. ([#15](https://github.com/bitwisexornot/netbranch/pull/15), [#16](https://github.com/bitwisexornot/netbranch/pull/16), [#17](https://github.com/bitwisexornot/netbranch/pull/17))
- **2026-12-17** Version 4.2 recorded the qualified client, Management and infrastructure sources. ([#18](https://github.com/bitwisexornot/netbranch/pull/18))
- **2026-12-26** Version 4.3 added external identity integration and machine enrollment. ([#19](https://github.com/bitwisexornot/netbranch/pull/19))
- **2026-12-27** Version 5.0 introduced site networking and delegated authorization. ([#20](https://github.com/bitwisexornot/netbranch/pull/20))
- **2026-12-29** Grouped sources by domain and centralized Ubuntu 26.04 installation materials. ([#21](https://github.com/bitwisexornot/netbranch/pull/21))
- **6.0.0 · Current source** Added the source installer, browser enrollment, machine invitations, numbered gateway routes and live IPv4 maps. ([#22](https://github.com/bitwisexornot/netbranch/pull/22))

## Source and licenses

NetBranch is a fork of NetBird v0.85.1. See the
[upstream authors](AUTHORS) and [license and asset inventory](docs/governance/licenses-v0.85.1.md).
The [root license](LICENSE) credits NetBird GmbH and contributors and applies
BSD 3-Clause by default. [Management](management/LICENSE), [Signal](services/transport/signal/LICENSE),
[Relay](services/transport/relay/LICENSE) and [Combined](services/composition/combined/LICENSE) carry AGPLv3 terms.
The [proxy](services/edge/proxy/LICENSE) and [IDP migration tool](tools/idp-migrate/LICENSE)
also include AGPLv3 license texts.

The [Android integration](client/android/app-integration/LICENSE) and
[Management integrations](management/internals/integrations/LICENSE) carry
GPLv3 texts. The [Signal dispatcher](services/transport/signal/dispatcher/LICENSE) has its own
BSD 3-Clause notice. Preserve applicable notices and review the corresponding
source obligations for the components you distribute or operate.

Site Manager embeds a [local subset of AdminLTE 4.10.6](third_party/adminlte/README.md).
Retain its [MIT notice](third_party/adminlte/LICENSE) with the distributed styles.

NetBird builds on WireGuard, Pion ICE and Rosenpass. WireGuard and its logo
are registered trademarks of Jason A. Donenfeld. Upstream NetBird acknowledges
support from Germany's StartUpSecure program and the CISPA Helmholtz Center
for Information Security.
