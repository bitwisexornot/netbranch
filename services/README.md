<!-- README.md|services/README.md|rev 1.0.0 -->
# Independently deployed services

These packages are separate from the six [5.0 packages](../installers/native/mesh/roles.json).
They have their own entry points, trust requirements and component licenses.
The coordinator and readers belong to [Management](../management/README.md).

| Group | Entry points | Scope |
| --- | --- | --- |
| Transport | [Signal](transport/signal/README.md) and [Relay](transport/relay/) | Signal registers peers and exchanges messages. Relay forwards frames between participating endpoints. The optional build diagnostics compile both. |
| Edge | [Proxy](edge/proxy/README.md) and [upload server](edge/upload-server/) | Private resource access, access checks, backend publication, web assets and a separate support upload service. |
| Composition | [Combined](composition/combined/) | Standalone process combining Management, Signal and related service configuration. It uses a separate YAML contract. |

For a transport build, supply a cache covering both service graphs and run
`installers/native/build.sh /srv/build/new-output --transport-checks`.
Inspect `check-only/` separately. No package or systemd activation is added
for these two binaries. For the standalone release targets see
[contributor instructions](../CONTRIBUTING.md) and the [licensing index](../docs/governance/licenses-v0.85.1.md).
