<!-- README.md|docs/README.md|rev 1.0.0 -->
# NetBranch documentation

Start at the [commissioning guide](../installers/README.md) for new Ubuntu 26.04
or Debian 13 hosts. A deployment needs a compatible external issuer and
independently administered storage.

| Area | What to read |
| --- | --- |
| [Identity](identity/) | [Initial trust](identity/IDENTITY_TRUST.md), [approval and login](identity/WAVE_LOGIN.md) and [trust configuration](../management/server/mesh/README.md#wave-trust-and-readers). |
| [Operations](operations/RUNBOOK.md) | Role selection, start order, verification, failover, recovery, decommissioning and retained state. |
| [Implementation](development/LAYOUT.md) | Location changes, package boundaries and test placement. See also the [upstream integration guide](development/REBASE_GUIDE.md). |
| [Governance](governance/) | [Fork provenance](governance/README_FORK.md), [component licensing and assets](governance/licenses-v0.85.1.md), [contributor guidance](../CONTRIBUTING.md). |
| [Qualification](qualification/README.md) | Current evidence, scope and dependencies. [Earlier measurements](../retired/qualification/) keep their original revisions. |
| [Reference](reference/) | [Agent Network implementation](reference/agent-networks/README.md), [domain validation](reference/custom-domain-validation.md), media. These optional components have separate deployment contracts. |

## Component manuals

The [coordinator](../management/server/mesh/README.md) and
[agent](../client/internal/meshagent/README.md) manuals live with their package
inputs. They ship with the applicable binaries. The
[endpoint setup guide](../installers/native/mesh/ENDPOINTS.md) covers resolver
selection and the [local services guide](../installers/native/mesh/ROLES.md)
covers device state and updates. The [test index](../tests/README.md)
links the runner, topologies, reproducibility scripts and operational limits.
