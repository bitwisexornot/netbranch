#!/bin/bash
# package.sh|installers/native/mesh/package.sh|rev 5.0.3
# Called by the host builder. No executable from the payload runs on the host.
set -euo pipefail
umask 022
[[ $# == 1 && $1 == /* && -d $1/bin && ! -e $1/debian ]]
out=$1
source_dir=installers/native/mesh
version=5.0.0

# A build on the newer release may require symbols absent on Debian 13.
# Use the highest imported symbol version, preserving the supported minimum.
abi_floor() {
    local pattern=$1 floor=$2
    { echo "$floor"; sed -nE "s/.*Name: ${pattern}_([0-9.]+) .*/\1/p" <<<"$abi"; } |
        LC_ALL=C sort -V | tail -n1
}

for role in netbranch-mesh netbranch-request netbranch-mesh-agent \
            netbranch-mobile-client netbranch-device-manager netbranch-fleet-updater; do
    abi=$(LC_ALL=C readelf --version-info "$out/bin/$role")
    libc=$(abi_floor GLIBC 2.41)
    root="$out/debian/$role"
    install -d -m 0755 "$root" "$root/DEBIAN" "$root/usr/share/doc/$role"
    install -Dm0755 "$out/bin/$role" "$root/usr/lib/netbranch/$version/$role"
    install -d -m 0755 "$root/usr/bin"
    ln -s "../lib/netbranch/$version/$role" "$root/usr/bin/$role"
    install -m 0644 "$source_dir/README.md" "$root/usr/share/doc/$role/INSTALL.md"
    install -m 0644 "$source_dir/roles.json" "$root/usr/share/doc/$role/roles.json"
    install -m 0644 LICENSE "$root/usr/share/doc/$role/copyright"
    if [[ $role == netbranch-mesh ]]; then
        description="NetBranch coordinator, withdrawal readers and Site Manager"
        dependencies="libc6 (>= $libc), systemd (>= 257)"
        install -m 0644 management/LICENSE "$root/usr/share/doc/$role/AGPL-3"
        install -m 0644 management/server/mesh/README.md "$root/usr/share/doc/$role/README.md"
        install -m 0644 "$source_dir/roles.sql" "$root/usr/share/doc/$role/roles.sql"
        for unit in netbranch-mesh.service netbranch-readers.service; do
            install -Dm0644 "$source_dir/$unit" "$root/usr/lib/systemd/system/$unit"
        done
        for config in sysusers tmpfiles; do
            install -Dm0644 "$source_dir/$config.conf" "$root/usr/lib/$config.d/netbranch-mesh.conf"
        done
        install -m 0755 "$source_dir/postinst" "$source_dir/prerm" "$root/DEBIAN/"
    elif [[ $role == netbranch-mesh-agent ]]; then
        description="NetBranch 5.0 Linux station, attended and unattended routed endpoints"
        dependencies="libc6 (>= $libc), systemd (>= 257), unbound (>= 1.22), iproute2, nftables"
        install -m 0644 "$source_dir/netbranch.conf" "$root/usr/share/doc/$role/"
        install -m 0644 "$source_dir/unbound.apparmor" "$root/usr/share/doc/$role/"
        install -Dm0755 "$source_dir/install-resolver" "$root/usr/sbin/netbranch-mesh-resolver"
        install -m 0644 "$source_dir/ENDPOINTS.md" "$root/usr/share/doc/$role/"
        install -m 0644 client/internal/meshagent/README.md "$root/usr/share/doc/$role/AGENT.md"
        for agent in station-agent human-client machine-client; do
            unit="$root/usr/lib/systemd/system/netbranch-$agent.service"
            install -Dm0644 "$source_dir/agent.service.in" "$unit"
            sed -i "s/@ROLE@/$agent/g" "$unit"
            for other in station-agent human-client machine-client; do
                if [[ $agent != "$other" ]]; then
                    sed -i "/^ConditionPathExists=\/etc\/netbranch/a ConditionPathExists=!/etc/netbranch/$other.toml" "$unit"
                fi
            done
        done
        for hook in postinst prerm; do
            install -m 0755 "$source_dir/agent.$hook" "$root/DEBIAN/$hook"
        done
    elif [[ $role == netbranch-request ]]; then
        description="NetBranch station certificate request and verified leaf installation"
        dependencies="libc6 (>= $libc), libssl3t64 (>= $(abi_floor OPENSSL 3.0.0))"
    else
        application=${role#netbranch-}
        description="NetBranch 5.0 local $application service"
        dependencies="libc6 (>= $libc), systemd (>= 257)"
        install -d -m 0755 "$root/usr/lib/systemd/system" "$root/usr/lib/sysusers.d"
        sed "s/@ROLE@/$application/g" "$source_dir/role.service.in" > "$root/usr/lib/systemd/system/$role.service"
        printf 'u nb-%s - "NetBranch %s" /nonexistent /usr/sbin/nologin\n' "$application" "$application" > "$root/usr/lib/sysusers.d/$role.conf"
        for hook in postinst prerm; do
            sed "s/@ROLE@/$application/g" "$source_dir/role.$hook" > "$root/DEBIAN/$hook"
            chmod 0755 "$root/DEBIAN/$hook"
        done
        install -m 0644 "$source_dir/ROLES.md" "$root/usr/share/doc/$role/ROLES.md"
    fi
    if [[ $role != netbranch-request ]]; then
        python3 -IB "$source_dir/notices.py" "$out/bin/$role" "$out/MODULES.txt" \
            "$(go env GOMODCACHE)" "$root/usr/share/doc/$role/third-party"
    fi
    python3 -IB "$source_dir/toolchain-notices.py" "$role" "$root/usr/share/doc/$role"
    cat > "$root/DEBIAN/control" <<CONTROL
Package: $role
Version: $version
Section: net
Priority: optional
Architecture: amd64
Depends: $dependencies
Maintainer: NetBranch local builds <root@localhost>
Description: $description
CONTROL
    # Compute from the final immutable paths only. Do not hash the open manifest.
    (cd "$root" && find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum) > "$out/$role.sha256"
    install -m 0644 "$out/$role.sha256" "$root/usr/share/doc/$role/SHA256SUMS"
    dpkg-deb --root-owner-group --threads-max=2 -Zzstd -z3 --build "$root" "$out/${role}_${version}_amd64.deb"
    dpkg-deb --contents "$out/${role}_${version}_amd64.deb" > "$out/$role.contents"
done
