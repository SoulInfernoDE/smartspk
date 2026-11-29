#!/bin/sh
# Builds a .deb from a static binary:
#   packaging/build-deb.sh path/to/smartspk amd64|arm64 [output folder]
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

doc="$work/usr/share/doc/smartspk"
install -Dm0755 "$bin" "$work/usr/bin/smartspk"
for unit in smartspk.service smartspk.socket smartspk-mcp.service smartspk-mcp.socket; do
    install -Dm0644 "$root/deploy/systemd/$unit" "$work/usr/lib/systemd/system/$unit"
done
install -Dm0644 "$root/deploy/systemd/smartspk.sysusers" "$work/usr/lib/sysusers.d/smartspk.conf"
install -Dm0644 "$root/smartspk.example.toml" "$doc/smartspk.example.toml"
install -Dm0644 "$root/README.md" "$doc/README.md"
install -Dm0644 "$root/README.de.md" "$doc/README.de.md"
install -d -m0755 "$work/etc/smartspk" "$work/DEBIAN"
cat > "$doc/copyright" <<COPYRIGHT
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: smartspk
Source: https://github.com/SoulInfernoDE/smartspk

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
Package: smartspk
Version: $debversion
Architecture: $arch
Maintainer: SoulInfernoDE <3682343+SoulInfernoDE@users.noreply.github.com>
Homepage: https://github.com/SoulInfernoDE/smartspk
Section: net
Recommends: systemd
Priority: optional
Description: package registry for Synology Package Center
 Checks SPK packages, previews what a device would be offered, serves a folder
 of packages as a package source and offers the checks to MCP clients.
CONTROL
cat > "$work/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
# Without systemd there is no service, and checking packages needs no user.
if command -v systemd-sysusers >/dev/null; then systemd-sysusers smartspk.conf; fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    for unit in smartspk smartspk-mcp; do
        if systemctl is-active --quiet "$unit"; then systemctl restart "$unit" || true; fi
    done
fi
POSTINST
cat > "$work/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
    systemctl disable --now smartspk.socket smartspk.service smartspk-mcp.socket smartspk-mcp.service || true
fi
PRERM
cat > "$work/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
POSTRM
chmod 0755 "$work/DEBIAN/postinst" "$work/DEBIAN/prerm" "$work/DEBIAN/postrm"

mkdir -p "$out"
dpkg-deb --root-owner-group --build "$work" "$out/smartspk_${version}_$arch.deb"
