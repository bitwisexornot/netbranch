<!-- continuation-06.md|docs/mesh5/continuation-06.md|rev 5.0.0 -->

# NetBranch 5.0 engineering status

The [catalog](acceptance.json) records 22 of 24 isolated criteria as
passed. Q13 covers station credential rotation and withdrawal. Q16 covers
Site Manager policy changes, rollback and retirement. Q20 covers the
mobile client, device manager and updater packages. This is a development
preview for fresh installations.

Q01 remains open for build and supplier review, including repeatable
generation of the retained HTTP models and client daemon bindings.
Q24 depends on Q01. Follow the [offline verification procedure](../../tests/integration/native/README.md)
for the required tools. Run `python3 -IB docs/mesh5/check.py` from the
checkout root to verify the public catalog and NetBranch source records.
The [public build comparison](../../tests/integration/native/observed-06-resolver.json)
covers six packages. The paired integration records are kept separately.
