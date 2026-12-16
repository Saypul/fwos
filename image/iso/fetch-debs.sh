#!/bin/bash
# Download fwos's packages and every dependency into a flat apt repository
# for the offline ISO. Runs as root in a debian:trixie container.
#
# Only the point release (trixie main, no -updates/-security) is used, so
# the versions match the base system on the current netinst ISO; security
# updates come later with 'apt upgrade'.
#   image/iso/fetch-debs.sh <outdir>
set -euo pipefail

OUT=${1:?usage: fetch-debs.sh <outdir>}
HERE=$(cd "$(dirname "$0")" && pwd)

rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
cat > /etc/apt/sources.list.d/trixie.sources <<'SRC'
Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
SRC
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends apt-utils >/dev/null

# An empty dpkg status makes apt fetch the whole dependency closure, not
# just what this container happens to lack.
rm -rf "$OUT"
mkdir -p "$OUT/partial"
: > /tmp/empty-status
# shellcheck disable=SC2046
apt-get -q -y --download-only --no-install-recommends \
	-o Dir::State::status=/tmp/empty-status -o Dir::Cache::archives="$OUT" \
	install $(cat "$HERE/packages.txt") >/dev/null
rm -rf "$OUT/partial" "$OUT/lock"

cd "$OUT"
apt-ftparchive packages . > Packages
gzip -9k Packages
apt-ftparchive release . > Release
chmod -R a+rX .
echo ">> $(ls *.deb | wc -l) packages, $(du -sh . | cut -f1)"
