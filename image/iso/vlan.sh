#!/bin/sh
# Runs in the Debian installer (preseed/early_command), before the network
# is configured: netcfg asks about VLANs only at medium priority, which
# the automatic install skips, so ask here and pass the answer on. With
# yes, netcfg asks for the VLAN ID right after the network card.
. /usr/share/debconf/confmodule
debconf-loadtemplate fwos /fwos/fwos.templates || exit 0

# The "lewat VLAN" boot entry already answered.
if db_fget netcfg/use_vlan seen && [ "$RET" = true ]; then
	exit 0
fi
db_fset fwos/use-vlan seen false
db_input critical fwos/use-vlan || exit 0
db_go || exit 0
db_get fwos/use-vlan
db_set netcfg/use_vlan "$RET"
db_fset netcfg/use_vlan seen true
exit 0
