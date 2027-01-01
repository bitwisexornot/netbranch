<!-- README.md|tools/uuidv8/README.md|rev 1.0.0 -->

# Offline ID generation

`uuid8.c` and `uuid8.h` are the unmodified public-domain UUID8 2.0.1 implementation by Brian Verre from WAVE_Platform commit `10ce2682fb522e89c24b3dbf2293c329b555eddc5470cc395f415f42ab30a1b2`, paths `libs/wave_instance/src/uuid8.c` and `libs/wave_instance/include/wave_instance/uuid8.h`. The wrapper uses that implementation directly. No external service or third-party TOML library is needed.

From the repository root, run `make -C installers/native/netbranch-install uuidv8` and `./setup uuidv8 --toml organization_id`. Only create a new ID at the point where you register a new identity. Existing organization, invitation, host, service and certificate identifiers must agree with their issuers. This utility writes stdout and never registers an identity or changes a profile.
