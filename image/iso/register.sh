#!/bin/sh
# Runs as preseed/early_command, before the installer's main menu starts:
# adds netconf.sh as a main-menu step between network card detection
# (ethdetect, 1700) and network configuration (netcfg, 1800).
printf '\nPackage: fwos-netconf\nStatus: install ok unpacked\nVersion: 1\nDescription: Network Configuration (Bentara OS)\nInstaller-Menu-Item: 1750\n' >> /var/lib/dpkg/status
ln -sf /fwos/netconf.sh /var/lib/dpkg/info/fwos-netconf.postinst
