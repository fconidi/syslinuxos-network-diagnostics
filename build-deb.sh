#!/bin/bash
set -euo pipefail
umask 022

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:?usage: build-deb.sh OUTPUT_DIRECTORY}"
mkdir -p "$OUT"
OUT="$(realpath "$OUT")"
VERSION="$(sed -n 's/^Version: //p' "$HERE/packaging/control")"
CHANGELOG_VERSION="$(sed -n 's/^syslinuxos-network-diagnostics (\([^)]*\)).*/\1/p' "$HERE/packaging/changelog" | head -n 1)"
if [[ -z "$VERSION" || "$VERSION" != "$CHANGELOG_VERSION" ]]; then
    printf '%s\n' 'Version in packaging/control and packaging/changelog must match.' >&2
    exit 1
fi
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$HERE" log -1 --format=%ct 2>/dev/null || date +%s)}"
if [[ ! "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]]; then
    printf '%s\n' 'SOURCE_DATE_EPOCH must be an integer timestamp.' >&2
    exit 1
fi
export SOURCE_DATE_EPOCH
STAGE="$(mktemp -d "$OUT/package.XXXXXX")"
chmod 755 "$STAGE"
trap 'rm -rf -- "$STAGE"' EXIT

install -Dm644 "$HERE/packaging/control" "$STAGE/DEBIAN/control"
install -Dm755 "$HERE/packaging/launcher" "$STAGE/usr/bin/syslinuxos-network-diagnostics"
while IFS= read -r -d '' source_file; do
    install -Dm644 "$source_file" \
        "$STAGE/usr/lib/syslinuxos-network-diagnostics/$(basename "$source_file")"
done < <(find "$HERE/source" -maxdepth 1 -type f -name '*.py' -print0 | sort -z)
for size in 48 128; do
    install -Dm644 "$HERE/images/syslinuxos-network-diagnostics-${size}.png" \
        "$STAGE/usr/share/icons/hicolor/${size}x${size}/apps/syslinuxos-network-diagnostics.png"
done
install -Dm644 "$HERE/images/syslinuxos-network-diagnostics.png" \
    "$STAGE/usr/share/icons/hicolor/256x256/apps/syslinuxos-network-diagnostics.png"
mkdir -p "$STAGE/usr/share/pixmaps"
ln -s ../icons/hicolor/256x256/apps/syslinuxos-network-diagnostics.png \
    "$STAGE/usr/share/pixmaps/syslinuxos-network-diagnostics.png"
install -Dm644 "$HERE/packaging/syslinuxos-network-diagnostics.desktop" \
    "$STAGE/usr/share/applications/syslinuxos-network-diagnostics.desktop"
install -Dm644 "$HERE/packaging/syslinuxos-network-diagnostics.menu" \
    "$STAGE/etc/xdg/menus/applications-merged/syslinuxos-network-diagnostics.menu"
printf '%s\n' '/etc/xdg/menus/applications-merged/syslinuxos-network-diagnostics.menu' \
    > "$STAGE/DEBIAN/conffiles"
install -Dm644 "$HERE/README.md" \
    "$STAGE/usr/share/doc/syslinuxos-network-diagnostics/README.md"
install -Dm644 "$HERE/packaging/copyright" \
    "$STAGE/usr/share/doc/syslinuxos-network-diagnostics/copyright"
gzip -n -9c "$HERE/packaging/changelog" \
    > "$STAGE/usr/share/doc/syslinuxos-network-diagnostics/changelog.gz"
install -Dm644 "$HERE/man/syslinuxos-network-diagnostics.1" \
    "$STAGE/usr/share/man/man1/syslinuxos-network-diagnostics.1"
gzip -n -9 "$STAGE/usr/share/man/man1/syslinuxos-network-diagnostics.1"

desktop-file-validate \
    "$STAGE/usr/share/applications/syslinuxos-network-diagnostics.desktop"
python3 - \
    "$STAGE/usr/share/applications/syslinuxos-network-diagnostics.desktop" \
    "$STAGE/etc/xdg/menus/applications-merged/syslinuxos-network-diagnostics.menu" <<'PY'
import configparser
import sys
import xml.etree.ElementTree as ET

desktop = configparser.ConfigParser(interpolation=None, strict=False)
if not desktop.read(sys.argv[1], encoding='utf-8'):
    raise SystemExit('Unable to read desktop entry')
categories = desktop['Desktop Entry'].get('Categories', '').split(';')
if not {'Network', 'X-SysLinuxOS-Networking'}.issubset(categories):
    raise SystemExit('Desktop entry must be listed in the SysLinuxOS Networking menu')

menu = ET.parse(sys.argv[2]).getroot()
menu_names = {node.text for node in menu.findall('.//Menu/Name')}
filenames = {node.text for node in menu.findall('.//Include/Filename')}
if 'SysLinuxOS Tools' not in menu_names:
    raise SystemExit('Merged menu must include SysLinuxOS Tools')
if 'syslinuxos-network-diagnostics.desktop' not in filenames:
    raise SystemExit('Merged menu must include this application')
PY
find "$STAGE" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

dpkg-deb --root-owner-group --build \
    "$STAGE" "$OUT/syslinuxos-network-diagnostics_${VERSION}_all.deb"
