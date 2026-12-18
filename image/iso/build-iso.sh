#!/bin/bash
# Build a Bentara OS (fwos) installer ISO by remastering a Debian 13 image:
# the fwos payload and preseed.cfg are appended to the installer initrd and
# the BIOS/UEFI boot menus, with the Bentara splash, default to
# "Install Bentara OS".
#
#   online  (default) netboot mini.iso, ~70 MB; packages are downloaded
#           from deb.debian.org during install.
#   offline netinst ISO + every fwos package as a repo on the disc,
#           ~1 GB; installs without network, includes NIC/RAID firmware.
#
# Run on Debian 13 (or `make iso` / `make iso-offline`, which use a
# debian:trixie container):
#   image/iso/build-iso.sh <version> [online|offline] [base.iso]
# Needs: xorriso cpio gzip curl (installed automatically when run as root);
# offline also runs fetch-debs.sh, which needs Debian 13 and root.
set -euo pipefail

VERSION=${1:?usage: build-iso.sh <version> [online|offline] [base.iso]}
KIND=${2:-online}
BASE=${3:-}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/image/iso"
case "$KIND" in
online)
	OUT="$ROOT/dist/bentara-os-$VERSION-installer-amd64.iso"
	URL=https://deb.debian.org/debian/dists/trixie/main/installer-amd64/current/images
	SUMNAME=./netboot/mini.iso
	BOOT=/ # kernel/initrd directory on the ISO
	MENU=/ # isolinux menu files and splash.png
	;;
offline)
	OUT="$ROOT/dist/bentara-os-$VERSION-offline-amd64.iso"
	URL=https://cdimage.debian.org/debian-cd/current/amd64/iso-cd
	SUMNAME=
	BOOT=/install.amd/
	MENU=/isolinux/
	;;
*)
	echo "unknown kind $KIND (online|offline)"
	exit 1
	;;
esac

need() { command -v "$1" >/dev/null; }
if ! need xorriso || ! need cpio || ! need curl; then
	[ "$(id -u)" = 0 ] || { echo "install xorriso, cpio and curl first"; exit 1; }
	apt-get update -qq
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends xorriso cpio gzip curl ca-certificates >/dev/null
fi
[ -x "$ROOT/bin/fwctl" ] || { echo "bin/fwctl missing: run 'make build' first"; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo ">> fetching Debian's SHA256SUMS"
curl -fsSL -o "$WORK/SHA256SUMS" "$URL/SHA256SUMS"
if [ "$KIND" = offline ]; then
	# Pin to Debian 13: "current" moves to the next release one day.
	SUMNAME=$(awk '$2 ~ /^debian-13\.[0-9.]+-amd64-netinst\.iso$/ {print $2}' "$WORK/SHA256SUMS")
	[ -n "$SUMNAME" ] || { echo "no Debian 13 netinst in $URL"; exit 1; }
fi
if [ -z "$BASE" ]; then
	echo ">> downloading $(basename "$SUMNAME")"
	BASE="$WORK/base.iso"
	curl -fsSL -o "$BASE" "$URL/${SUMNAME#./}"
fi
echo ">> verifying $(basename "$SUMNAME")"
want=$(awk -v n="$SUMNAME" '$2 == n {print $1}' "$WORK/SHA256SUMS")
got=$(sha256sum "$BASE" | cut -d' ' -f1)
[ -n "$want" ] && [ "$want" = "$got" ] || { echo "checksum mismatch ($got != $want)"; exit 1; }

echo ">> extracting boot files"
xorriso -osirrox on -indev "$BASE" \
	-extract "${BOOT}initrd.gz" "$WORK/initrd.gz" \
	-extract /boot/grub/grub.cfg "$WORK/grub.cfg" >/dev/null 2>&1
if [ "$KIND" = online ]; then
	ISOLINUX=/isolinux.cfg
else
	ISOLINUX=/isolinux/isolinux.cfg
fi
xorriso -osirrox on -indev "$BASE" -extract "$ISOLINUX" "$WORK/isolinux.cfg" \
	-extract "${MENU}menu.cfg" "$WORK/menu.cfg" -extract "${MENU}stdmenu.cfg" "$WORK/stdmenu.cfg" >/dev/null 2>&1
chmod u+w "$WORK"/*

echo ">> building payload"
P="$WORK/payload"
mkdir -p "$P/fwos/deploy"
sed "s/@PACKAGES@/$(cat "$HERE/packages.txt")/" "$HERE/preseed.cfg" > "$P/preseed.cfg"
if [ "$KIND" = offline ]; then
	cat "$HERE/preseed-offline.cfg" >> "$P/preseed.cfg"
fi
grep -q '^d-i pkgsel/include string nftables' "$P/preseed.cfg" || { echo "package list not substituted"; exit 1; }
install -m 0755 "$ROOT/bin/fwctl" "$P/fwos/fwctl"
install -m 0755 "$HERE/install-target.sh" "$P/fwos/install-target.sh"
install -m 0755 "$HERE/ask.sh" "$P/fwos/ask.sh"
install -m 0755 "$HERE/vlan.sh" "$P/fwos/vlan.sh"
install -m 0644 "$HERE/fwos.templates" "$P/fwos/fwos.templates"
install -m 0644 "$HERE/packages.txt" "$P/fwos/packages.txt"
install -m 0644 "$ROOT"/deploy/*.service "$P/fwos/deploy/"
install -m 0644 "$ROOT/README.md" "$P/fwos/README.md"
install -m 0644 "$ROOT/examples/config.yaml" "$P/fwos/config.example.yaml"
# The kernel unpacks concatenated cpio archives in order, so appending a
# second one adds files to the installer's root filesystem.
(cd "$P" && find . | LC_ALL=C sort | cpio -o -H newc -R 0:0 --quiet | gzip -9) >> "$WORK/initrd.gz"

echo ">> patching boot menus"
# The menu files are written for mini.iso (kernel and initrd at the root);
# the offline ISO points them at netinst's /install.amd/.
if [ "$KIND" = online ]; then
	cp "$HERE/txt.cfg" "$WORK/txt.cfg"
	cp "$HERE/grub-menu.cfg" "$WORK/grub-menu.cfg"
else
	{
		echo "default install"
		sed -e "s#kernel linux#kernel ${BOOT}vmlinuz#" -e "s#initrd=initrd.gz#initrd=${BOOT}initrd.gz#" "$HERE/txt.cfg"
	} > "$WORK/txt.cfg"
	sed -e "s#/linux #${BOOT}vmlinuz #" -e "s#/initrd.gz#${BOOT}initrd.gz#" "$HERE/grub-menu.cfg" > "$WORK/grub-menu.cfg"
fi
# BIOS: wait 10 s on the menu instead of forever (mini.iso's file has CRLF
# endings).
sed -i 's/^timeout 0\(\r\?\)$/timeout 100\1/' "$WORK/isolinux.cfg"
grep -q '^timeout 100' "$WORK/isolinux.cfg" || { echo "could not set the BIOS menu timeout"; exit 1; }
# BIOS menu in the panel's look: black and white, the selected entry
# black on International Orange; Indonesian hints. The splash
# (image/iso/splash.png, rendered from splash.html, 640x480) replaces
# Debian's for both the BIOS menu and GRUB.
# (Debian's title starts with a BEL character and may end in CR.)
sed -i 's/^menu title.*Debian GNU\/Linux installer menu[^[:cntrl:]]*\([[:cntrl:]]\?\)$/menu title Bentara OS installer\1/' "$WORK/menu.cfg"
sed -i -e 's/^menu color sel[[:space:]].*/menu color sel		* #ff0b0b0c #ffff4f00 none/' \
	-e 's/^menu color hotsel[[:space:]].*/menu color hotsel	1;7;37;40 #ff0b0b0c #ffff4f00 none/' \
	-e 's/^menu color tabmsg[[:space:]].*/menu color tabmsg	* #ff9a9ba1 #00000000 none/' \
	-e 's/^menu tabmsg .*/menu tabmsg ENTER untuk mulai, TAB untuk mengubah opsi boot/' "$WORK/stdmenu.cfg"
printf 'menu color unsel	* #ffd4d4d8 #00000000 none\nmenu color timeout_msg	* #ff9a9ba1 #00000000 none\nmenu color timeout	* #ffff4f00 #00000000 none\nmenu autoboot Mulai otomatis dalam # detik\n' >> "$WORK/stdmenu.cfg"
grep -q '^menu title Bentara OS' "$WORK/menu.cfg" || { echo "could not set the BIOS menu title"; exit 1; }
grep -q '#ffff4f00' "$WORK/stdmenu.cfg" && grep -q '^menu tabmsg ENTER' "$WORK/stdmenu.cfg" || { echo "could not set the BIOS menu colours"; exit 1; }
# UEFI: keep the stock font/theme preamble, replace the entries. GRUB's
# menu has only 16 text colours: brown is its orange.
sed '/^menuentry /,$d' "$WORK/grub.cfg" > "$WORK/grub-fwos.cfg"
printf 'set color_normal=light-gray/black\nset color_highlight=black/brown\nset menu_color_normal=light-gray/black\nset menu_color_highlight=black/brown\n\n' >> "$WORK/grub-fwos.cfg"
cat "$WORK/grub-menu.cfg" >> "$WORK/grub-fwos.cfg"
for f in "$WORK/txt.cfg" "$WORK/grub-fwos.cfg"; do
	if [ "$KIND" = offline ] && { grep -q '/linux \|kernel linux\|=initrd.gz' "$f" || grep -q 'install.amd/install.amd' "$f"; }; then
		echo "boot menu paths wrong in $(basename "$f")"
		exit 1
	fi
done

MAP=(-map "$WORK/grub-fwos.cfg" /boot/grub/grub.cfg -map "$WORK/initrd.gz" "${BOOT}initrd.gz"
	-map "$WORK/menu.cfg" "${MENU}menu.cfg" -map "$WORK/stdmenu.cfg" "${MENU}stdmenu.cfg" -map "$HERE/splash.png" "${MENU}splash.png")
if [ "$KIND" = online ]; then
	MAP+=(-map "$WORK/txt.cfg" /txt.cfg -map "$WORK/isolinux.cfg" /isolinux.cfg
		-volid "BENTARA_$(echo "$VERSION" | tr -c 'A-Za-z0-9\n' '_')")
else
	# netinst's menu.cfg includes gtk.cfg first (the default entry), then
	# txt.cfg: put the fwos entries first and drop the stock "Install".
	echo "# fwos: see gtk.cfg" > "$WORK/empty.cfg"
	REPO="$ROOT/dist/offline-repo"
	if [ ! -f "$REPO/Packages" ]; then
		echo ">> fetching packages for the offline repo"
		"$HERE/fetch-debs.sh" "$REPO"
	fi
	MAP+=(-map "$WORK/txt.cfg" /isolinux/gtk.cfg -map "$WORK/empty.cfg" /isolinux/txt.cfg
		-map "$WORK/isolinux.cfg" /isolinux/isolinux.cfg -map "$REPO" /fwos-repo)
fi

echo ">> writing $OUT"
mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"
xorriso -indev "$BASE" -outdev "$OUT" "${MAP[@]}" -boot_image any replay >/dev/null 2>&1
(cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256")
ls -l "$OUT"
