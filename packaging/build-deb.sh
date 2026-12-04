#!/bin/sh
# Builds a .deb from a static binary:
#   packaging/build-deb.sh path/to/nasdepot amd64|arm64 [output folder]
set -eu

bin=${1:?binary}
arch=${2:?architecture (amd64 or arm64)}
out=${3:-dist}
root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -n 1)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# mktemp creates 0700; the archive must not carry that over.
chmod 0755 "$work"

doc="$work/usr/share/doc/nasdepot"
install -Dm0755 "$bin" "$work/usr/bin/nasdepot"
# The name before, for scripts that still use it.
ln -s nasdepot "$work/usr/bin/smartspk"
for unit in nasdepot.service nasdepot.socket nasdepot-mcp.service nasdepot-mcp.socket; do
    install -Dm0644 "$root/deploy/systemd/$unit" "$work/usr/lib/systemd/system/$unit"
done
install -Dm0644 "$root/deploy/systemd/nasdepot.sysusers" "$work/usr/lib/sysusers.d/nasdepot.conf"
install -Dm0644 "$root/nasdepot.example.toml" "$doc/nasdepot.example.toml"
install -Dm0644 "$root/README.md" "$doc/README.md"
install -Dm0644 "$root/README.de.md" "$doc/README.de.md"
install -d -m0755 "$work/etc/nasdepot" "$work/DEBIAN"
cat > "$doc/copyright" <<COPYRIGHT
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: nasdepot
Source: https://github.com/SoulInfernoDE/synology-nas-depot

Files: *
Copyright: 2026 SoulInfernoDE
License: GPL-3.0-or-later
 On Debian systems, the full text of the GNU General Public License version 3
 can be found in /usr/share/common-licenses/GPL-3.
COPYRIGHT
chmod 0644 "$doc/copyright"
# A version such as 1.0.0-rc.1 has to sort before 1.0.0.
debversion=$(printf '%s' "$version" | sed 's/-/~/')
cat > "$work/DEBIAN/control" <<CONTROL
Package: nasdepot
Version: $debversion
Architecture: $arch
Maintainer: SoulInfernoDE <3682343+SoulInfernoDE@users.noreply.github.com>
Homepage: https://github.com/SoulInfernoDE/synology-nas-depot
Section: net
Recommends: systemd
Conflicts: smartspk
Replaces: smartspk
Provides: smartspk
Priority: optional
Description: Smart NAS Depot, a package source and registry for .spk files
 Checks SPK packages, previews what a device would be offered, serves a folder
 of packages as a package source and offers the checks to MCP clients.
 Formerly smartspk.
CONTROL
cat > "$work/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
# Without systemd there is no service, and checking packages needs no user.
if command -v systemd-sysusers >/dev/null; then systemd-sysusers nasdepot.conf; fi

# Taken over from smartspk, the name before: the data folder, the configuration and
# the settings of the units. The package of smartspk was removed just before and
# stopped its units; what was in use, as its data folder or configuration shows, is
# started again under the new name.
owned() { # everything of the old user belongs to the new one
    if id smartspk >/dev/null 2>&1 && id nasdepot >/dev/null 2>&1; then
        find "$1" -user smartspk -exec chown -h nasdepot {} +
        find "$1" -group smartspk -exec chgrp -h nasdepot {} +
    fi
}
renamed() {
    sed -i 's#/etc/smartspk/smartspk\.toml#/etc/nasdepot/nasdepot.toml#g
        s#/etc/smartspk/#/etc/nasdepot/#g; s#/var/lib/smartspk#/var/lib/nasdepot#g
        s#/run/smartspk/#/run/nasdepot/#g; s#SMARTSPK_#NASDEPOT_#g
        s#/usr/bin/smartspk#/usr/bin/nasdepot#g' "$1"
}
moved=
if [ -d /var/lib/smartspk ] && [ ! -e /var/lib/nasdepot ]; then
    mv /var/lib/smartspk /var/lib/nasdepot
    owned /var/lib/nasdepot
    moved=1
fi
if [ -d /etc/smartspk ]; then
    for old in /etc/smartspk/*; do
        [ -e "$old" ] || continue
        new="/etc/nasdepot/$(basename "$old" | sed 's/^smartspk/nasdepot/')"
        [ -e "$new" ] && continue
        cp -a "$old" "$new"
        owned "$new"
        case "$new" in *.toml) renamed "$new" ;; esac
        moved=1
    done
fi
mcp=
for unit in smartspk.service smartspk.socket smartspk-mcp.service smartspk-mcp.socket; do
    old="/etc/systemd/system/$unit.d"
    new="/etc/systemd/system/$(echo "$unit" | sed 's/^smartspk/nasdepot/').d"
    [ -d "$old" ] && [ ! -e "$new" ] || continue
    cp -a "$old" "$new"
    for file in "$new"/*.conf; do [ -f "$file" ] && renamed "$file"; done
    case "$unit" in smartspk-mcp.*) mcp=1 ;; esac
done

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    for unit in nasdepot nasdepot-mcp; do
        if systemctl is-active --quiet "$unit"; then systemctl restart "$unit" || true; fi
    done
    if [ -n "$moved" ] && [ -f /etc/nasdepot/nasdepot.toml ]; then
        systemctl enable --now nasdepot.service || true
    fi
    if [ -n "$mcp" ]; then systemctl enable --now nasdepot-mcp.socket || true; fi
fi
POSTINST
cat > "$work/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
    systemctl disable --now nasdepot.socket nasdepot.service nasdepot-mcp.socket nasdepot-mcp.service || true
fi
PRERM
cat > "$work/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
POSTRM
chmod 0755 "$work/DEBIAN/postinst" "$work/DEBIAN/prerm" "$work/DEBIAN/postrm"

mkdir -p "$out"
dpkg-deb --root-owner-group --build "$work" "$out/nasdepot_${version}_$arch.deb"
