<!-- README.md|docs/mesh5/README.md|rev 1.1.0 -->
# netbranch implementation sequence

Commission sites through a WAVE-authorized coordinator. Keep two independent public control origins, site reachability through redundant gateways, and direct paths under one current route plan.

See the [current engineering results](continuation-06.md) and the [earlier qualification record](qualification.md) for measured outcomes, failures and pending installation work. The [acceptance catalog](acceptance.json) is authoritative for integrated gates.

This draft tracks `wave-mesh-5`. Provision fresh network stores only. Never convert old enrollments or import older records. The catalog records isolated engineering checks. A source check alone does not qualify installed behavior.

| Phase | WAVE owns | NetBranch owns |
|---|---|---|
| P01–02 | Standalone and optional package boundaries, local user data | Network schema, UUIDv4 allocations and operating profiles |
| P03 | Site-local sessions, signed decisions and withdrawal publication | Scoped verification, independent issuer cursors and enforcement |
| P04–07 | Site eligibility, application endpoints and machine approval | A/B control, routing, DNS, site enrollment and clients |
| P08–09 | Registration, subscriber, Audio, transcript and audit endpoints | Transport integrity, Site Manager, ordinary SSH reachability |
| P10–12 | Sensor authorization, capture processing and application health | Home assignment, path switching and signed fleet deployment |
| P13 | Independently built and installed WAVE roles | Integrated failover and reachability across 100 sites |

Run `python3 docs/mesh5/check.py` to verify the source boundary and catalog. Record both revisions, build identities and measured results separately for every installed run.

## Acceptance scope

[Revision 05](continuation-05.md) covers the installed and synthetic
checks, known gaps and next work. Use the [reduced results](results-05.json)
for exact counts and the [catalog](acceptance.json) for case verdicts.

[Revision 03](continuation-03.md) supersedes the field criteria in older
records. All mandatory checks are reproducible with host builds, isolated
guest services, disposable databases or synthetic workloads. No production
deployment, physical sensor, WAN, public DNS change, human field trial or
long wall-clock load run is required. The capacity cases cover the model
only. Prior installation results remain tied to their original inputs.
`release_ready` refers to the engineering checklist and never authorizes
publication, rollout or merge.

## Local source checks

Run `python3 -IB docs/mesh5/bindings.py` from this repository's root.
The [input list](inputs.json) and [manifest](contract.json) describe
NetBranch sources alone. No external checkout is needed. For an intentional
change use `--emit` to create a candidate outside this checkout. Review the
changed inputs, rebuild the affected products and rerun their tests before
accepting a new record. A checksum alone cannot prove interoperability.
