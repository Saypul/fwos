#!/bin/bash
# Build the fwos installer ISO by remastering Debian 13's netboot mini.iso:
# the fwos payload and preseed.cfg are appended to the installer initrd
# and the BIOS/UEFI boot menus default to "Install fwos".
#
# Run on Debian 13 (or `make iso`, which uses a debian:trixie container):
#   image/iso/build-iso.sh <version> [mini.iso]
# Needs: xorriso cpio gzip curl (installed automatically when run as root).
set -euo pipefail

VERSION=${1:?usage: build-iso.sh <version> [mini.iso]}
MINI=${2:-}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT="$ROOT/dist/fwos-$VERSION-installer-amd64.iso"
MIRROR=https://deb.debian.org/debian/dists/trixie/main/installer-amd64/current/images

need() { command -v "$1" >/dev/null; }
if ! need xorriso || ! need cpio || ! need curl; then
	[ "$(id -u)" = 0 ] || { echo "install xorriso, cpio and curl first"; exit 1; }
	apt-get update -qq
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends xorriso cpio gzip curl ca-certificates >/dev/null
fi
[ -x "$ROOT/bin/fwctl" ] || { echo "bin/fwctl missing: run 'make build' first"; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

if [ -z "$MINI" ]; then
	echo ">> downloading mini.iso"
	MINI="$WORK/mini.iso"
	curl -fsSL -o "$MINI" "$MIRROR/netboot/mini.iso"
fi
echo ">> verifying mini.iso against Debian's SHA256SUMS"
curl -fsSL -o "$WORK/SHA256SUMS" "$MIRROR/SHA256SUMS"
want=$(awk '$2 == "./netboot/mini.iso" {print $1}' "$WORK/SHA256SUMS")
got=$(sha256sum "$MINI" | cut -d' ' -f1)
[ -n "$want" ] && [ "$want" = "$got" ] || { echo "mini.iso checksum mismatch ($got != $want)"; exit 1; }

echo ">> extracting boot files"
xorriso -osirrox on -indev "$MINI" \
	-extract /initrd.gz "$WORK/initrd.gz" \
	-extract /isolinux.cfg "$WORK/isolinux.cfg" \
	-extract /boot/grub/grub.cfg "$WORK/grub.cfg" >/dev/null 2>&1
chmod u+w "$WORK"/*

echo ">> building payload"
P="$WORK/payload"
mkdir -p "$P/fwos/deploy"
install -m 0644 "$ROOT/image/iso/preseed.cfg" "$P/preseed.cfg"
install -m 0755 "$ROOT/bin/fwctl" "$P/fwos/fwctl"
install -m 0755 "$ROOT/image/iso/install-target.sh" "$P/fwos/install-target.sh"
install -m 0755 "$ROOT/image/iso/ask.sh" "$P/fwos/ask.sh"
install -m 0644 "$ROOT/image/iso/fwos.templates" "$P/fwos/fwos.templates"
install -m 0644 "$ROOT"/deploy/*.service "$P/fwos/deploy/"
install -m 0644 "$ROOT/README.md" "$P/fwos/README.md"
install -m 0644 "$ROOT/examples/config.yaml" "$P/fwos/config.example.yaml"
# The kernel unpacks concatenated cpio archives in order, so appending a
# second one adds files to the installer's root filesystem.
(cd "$P" && find . | LC_ALL=C sort | cpio -o -H newc -R 0:0 --quiet | gzip -9) >> "$WORK/initrd.gz"

echo ">> patching boot menus"
# BIOS: wait 10 s on the menu instead of forever (the file has CRLF endings).
sed -i 's/^timeout 0\(\r\?\)$/timeout 100\1/' "$WORK/isolinux.cfg"
grep -q '^timeout 100' "$WORK/isolinux.cfg" || { echo "could not set the BIOS menu timeout"; exit 1; }
# UEFI: keep the stock font/theme preamble, replace the entries.
sed '/^menuentry /,$d' "$WORK/grub.cfg" > "$WORK/grub-fwos.cfg"
cat "$ROOT/image/iso/grub-menu.cfg" >> "$WORK/grub-fwos.cfg"

echo ">> writing $OUT"
mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"
xorriso -indev "$MINI" -outdev "$OUT" \
	-volid "FWOS_$(echo "$VERSION" | tr -c 'A-Za-z0-9\n' '_')" \
	-map "$WORK/initrd.gz" /initrd.gz \
	-map "$ROOT/image/iso/txt.cfg" /txt.cfg \
	-map "$WORK/isolinux.cfg" /isolinux.cfg \
	-map "$WORK/grub-fwos.cfg" /boot/grub/grub.cfg \
	-boot_image any replay >/dev/null 2>&1
(cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256")
ls -l "$OUT"
