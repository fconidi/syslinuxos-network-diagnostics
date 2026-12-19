#!/bin/bash
set -euo pipefail
umask 022

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:?usage: build-deb.sh OUTPUT_DIRECTORY}"
mkdir -p "$OUT"
OUT="$(realpath "$OUT")"
STAGE="$(mktemp -d "$OUT/package.XXXXXX")"
chmod 755 "$STAGE"
trap 'rm -rf -- "$STAGE"' EXIT

install -Dm644 "$HERE/packaging/control" "$STAGE/DEBIAN/control"
install -Dm755 "$HERE/packaging/launcher" "$STAGE/usr/bin/syslinuxos-network-diagnostics"
while IFS= read -r -d '' source_file; do
    install -Dm644 "$source_file" \
        "$STAGE/usr/lib/syslinuxos-network-diagnostics/$(basename "$source_file")"
done < <(find "$HERE/source" -maxdepth 1 -type f -name '*.py' -print0 | sort -z)
install -Dm644 "$HERE/images/syslinuxos-network-diagnostics.svg" \
    "$STAGE/usr/share/icons/hicolor/scalable/apps/syslinuxos-network-diagnostics.svg"
install -Dm644 "$HERE/packaging/syslinuxos-network-diagnostics.desktop" \
    "$STAGE/usr/share/applications/syslinuxos-network-diagnostics.desktop"
install -Dm644 "$HERE/packaging/syslinuxos-network-diagnostics.menu" \
    "$STAGE/etc/xdg/menus/applications-merged/syslinuxos-network-diagnostics.menu"
printf '%s\n' '/etc/xdg/menus/applications-merged/syslinuxos-network-diagnostics.menu' \
    > "$STAGE/DEBIAN/conffiles"
install -Dm644 "$HERE/README.md" \
    "$STAGE/usr/share/doc/syslinuxos-network-diagnostics/README.md"
install -Dm644 "$HERE/LICENSE" \
    "$STAGE/usr/share/doc/syslinuxos-network-diagnostics/copyright"

desktop-file-validate \
    "$STAGE/usr/share/applications/syslinuxos-network-diagnostics.desktop"
python3 - "$STAGE/etc/xdg/menus/applications-merged/syslinuxos-network-diagnostics.menu" <<'PY'
import sys
import xml.etree.ElementTree as ET
ET.parse(sys.argv[1])
PY

dpkg-deb --root-owner-group --build \
    "$STAGE" "$OUT/syslinuxos-network-diagnostics_0.1.1_all.deb"
