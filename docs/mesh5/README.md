<!-- README.md|docs/mesh5/README.md|rev 1.2.1 -->
# NetBranch 5.0 engineering results

All 24 [isolated engineering criteria](acceptance.json) passed. [Revision 07](results-07.json)
closes build and supplier verification (Q01) and the final contract check
(Q24). Use the [generator guide](../../tests/integration/native/README.md#retained-generators)
to repeat the offline comparison.

The first stable HTTP run differed in spacing around three policy enum
groups. Formatting the existing file with `gofmt` changed only 12 lines
of alignment and independently produced the generator's exact bytes.
The [two clean runs](../../tests/integration/native/contracts-07.json) now
match all six retained files. The four Management and proxy bindings
also matched in two fresh trees. The [build tools inventory](../../tests/integration/native/contract-suppliers-07.json)
covers 37 Go module versions and the protoc distribution.

The subsequent Go changes make transaction cleanup explicit, report
file cleanup failures and distinguish a missing link from a lookup error.
The mobile journal keeps its existing serialized fields. The new rollback
test checks the normal closed-transaction case and confirms that database
error details stay out of the diagnostic.

[Two independent builds](../../tests/integration/native/observed-07.json)
reproduced all six executable and package pairs from the [same 176 inputs](../../tests/integration/native/sources-07.sha256).
The request helper remains byte-identical to revision 06. Five Go executables
changed. The package file lists, control scripts, service units, notices,
module pins, command surfaces, database declarations and embedded assets
matched their predecessors. The third-party environment maintains separate
installation evidence. Historical trials retain their original identities.

## Implementation sequence

Commission sites through a coordinator authorized by the third-party
environment. Use two independent control origins for high availability
and redundant gateways for site connectivity. Keep one current route
plan. Use fresh stores and identities for every new installation.

| Phase | Third-party environment owns | NetBranch owns |
|---|---|---|
| P01–02 | Standalone and optional package boundaries, local user data | Network schema, UUIDv4 allocations and operating profiles |
| P03 | Site-local sessions, signed decisions and withdrawal publication | Scoped verification, independent issuer cursors and enforcement |
| P04–07 | Site eligibility, application endpoints and machine approval | A/B control, routing, DNS, site enrollment and clients |
| P08–09 | Registration, subscriber, Audio, transcript and audit endpoints | Transport integrity, Site Manager, ordinary SSH reachability |
| P10–12 | Sensor authorization, capture processing and application health | Home assignment, path switching and signed fleet deployment |
| P13 | Independently built and installed third-party roles | Integrated failover and reachability across 100 sites |

Run `python3 docs/mesh5/check.py` to verify the source boundary and catalog. Record both revisions, build identities and measured results separately for every installed run.

## Acceptance scope

[Revision 05](continuation-05.md) and [revision 06](continuation-06.md)
describe the installed and synthetic checks at those revisions. The
[catalog](acceptance.json) contains the current verdict for each case.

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
