#!/bin/sh
# Runs as preseed/early_command, before the installer's main menu starts:
# adds netconf.sh as a main-menu step between network card detection
# (ethdetect, 1700) and network configuration (netcfg, 1800).
#
# The entry ends with a blank line: the installer appends the packages it
# loads later to the same file, and without it the next one would run into
# this entry and hide it ("fwos-netconf is not installed" when the step
# is chosen again).
STATUS=${FWOS_STATUS:-/var/lib/dpkg/status}
printf '\nPackage: fwos-netconf\nStatus: install ok unpacked\nVersion: 1\nDescription: Network Configuration (Bentara OS)\nInstaller-Menu-Item: 1750\n\n' >> "$STATUS"
ln -sf /fwos/netconf.sh "${FWOS_INFO:-/var/lib/dpkg/info}/fwos-netconf.postinst"
