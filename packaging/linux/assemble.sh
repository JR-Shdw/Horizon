#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Called inside the distro builder; /work/horizon.tar.gz contains the sources.
set -euo pipefail
cd /work
tar -xzf horizon.tar.gz
cd horizon
version=$(python -c 'import tomllib; print(tomllib.load(open("pyproject.toml","rb"))["project"]["version"])')
read -r minor next < <(python -c 'import sys; m,n=sys.version_info[:2]; print(f"{m}.{n} {m}.{n+1}")')
if [[ $1 == arch ]]; then
    cd /work
    digest=$(sha256sum horizon.tar.gz | cut -d' ' -f1)
    sed -e "s/@VERSION@/${version/b/beta}/g" -e "s/@SHA256@/$digest/g" \
        -e "s/@PY_MINOR@/$minor/g" -e "s/@PY_NEXT@/$next/g" \
        horizon/packaging/linux/PKGBUILD.in > PKGBUILD
    chown -R builder:builder /work
    runuser -u builder -- env PATH="$PATH" makepkg --cleanbuild --noconfirm
    cp ./*.pkg.tar.zst /out/
    exit
fi
stage=/work/payload
bash packaging/linux/stage.sh "$stage"
# Keep the upstream prerelease before its final release in dpkg sort order.
debver="${version/b/\~beta}-1"
debarch=$(dpkg --print-architecture)
pydep="python3 (>= $minor), python3 (<< $next)"
for component in client mcp agent server; do
    pkg="$stage/$component"
    install -d "$pkg/DEBIAN"
    arch=$debarch
    case "$component" in
        client) desc='command-line client'; deps="$pydep, libc6, libgcc-s1, ca-certificates" ;;
        mcp) desc='MCP stdio server and federation hub'; deps='python3 (>= 3.12)'; arch=all ;;
        agent) desc='Rust agents and MCP gateway'; deps='libc6 (>= 2.41), libgcc-s1, ca-certificates' ;;
        server)
            desc='vault API, custody service and web interface'
            deps="$pydep, libc6 (>= 2.41), libgcc-s1, libldap2, libsodium23, libev4t64, libssl3t64, ca-certificates"
            printf '%s\n' /etc/rhorizon/server.env /etc/rhorizon/dynamic-engines.ini > "$pkg/DEBIAN/conffiles"
            ;;
    esac
    cat > "$pkg/DEBIAN/control" <<CONTROL
Package: rhorizon-$component
Version: $debver
Architecture: $arch
Maintainer: Resurgamus Horizon <horizon@resurgamus.com>
Section: admin
Priority: optional
Depends: $deps
Homepage: https://github.com/JR-Shdw/Horizon
Description: Resurgamus Horizon $desc
CONTROL
    if [[ $component == server ]]; then
        echo 'Suggests: postgresql, nginx' >> "$pkg/DEBIAN/control"
    fi
    dpkg-deb --root-owner-group -Zxz -z3 --build "$pkg" /out/
done
