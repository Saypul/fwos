#!/bin/sh
# Runs in the Debian installer (preseed/early_command), before the network
# is configured: netcfg asks about VLANs only at medium priority, which
# the automatic install skips, so ask for the VLAN ID here and hand it to
# netcfg. Empty means no VLAN.
. /usr/share/debconf/confmodule
debconf-loadtemplate fwos /fwos/fwos.templates || exit 0

# The "lewat VLAN" boot entry lets netcfg ask instead.
if db_fget netcfg/use_vlan seen && [ "$RET" = true ]; then
	exit 0
fi
while :; do
	db_fset fwos/vlan-id seen false
	db_input critical fwos/vlan-id || exit 0
	db_go || exit 0
	db_get fwos/vlan-id
	id=$(echo "$RET" | tr -d ' ')
	case "$id" in
	"" | 0) db_set netcfg/use_vlan false; break ;;
	*[!0-9]*) ;;
	*) if [ "$id" -ge 1 ] && [ "$id" -le 4094 ]; then
		db_set netcfg/use_vlan true
		db_set netcfg/vlan_id "$id"
		db_fset netcfg/vlan_id seen true
		break
	fi ;;
	esac
	db_subst fwos/error MSG "\"$RET\" bukan VLAN ID yang valid: isi 1-4094 atau kosongkan."
	db_fset fwos/error seen false
	db_input critical fwos/error || true
	db_go || true
done
db_fset netcfg/use_vlan seen true
exit 0
