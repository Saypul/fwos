#!/bin/sh
# Runs in the Debian installer as its own main-menu step, right after the
# network cards are detected and before netcfg (register.sh adds the step).
#
# With the "Network Configuration" boot entry it first shows a menu to
# build VLANs, bridges and LACP bonds, which are created at once. Then,
# for every install, it asks for the management interface and whether
# its IP is set manually or by DHCP, and hands both to netcfg. The bonds,
# bridges and the chosen interface go to $FWOS/netconf for
# install-target.sh, which passes them to fwctl init.
#
# Never fails the install: on any problem netcfg asks as usual. What it
# does goes to the installer's syslog (tag fwos-netconf).
FWOS=${FWOS_DIR:-/fwos}
SYS=${FWOS_SYS:-/sys/class/net}
STATE=$FWOS/netconf.state
. "${FWOS_CONFMODULE:-/usr/share/debconf/confmodule}"
debconf-loadtemplate fwos "$FWOS/fwos.templates" || exit 0
db_capb backup
db_settitle debian-installer/fwos-netconf/title

log() { logger -t fwos-netconf "$*" 2>/dev/null; }
msg() {
	log "error: $1"
	db_subst fwos/error MSG "$1"
	db_fset fwos/error seen false
	db_input critical fwos/error || true
	db_go || true
}
# note is msg for information rather than a mistake.
note() {
	db_subst fwos/note MSG "$1"
	db_fset fwos/note seen false
	db_input critical fwos/note || true
	db_go || true
}

# Network cards: links with a device behind them, not wireless.
nics() {
	for d in "$SYS"/*; do
		[ -e "$d/device" ] || continue
		[ -e "$d/wireless" ] || [ -e "$d/phy80211" ] && continue
		echo "${d##*/}"
	done
}
names() { awk -v k="$1" '$1 == k {print $2}' "$STATE" 2>/dev/null; }
# Members of bonds and bridges, and parents of VLANs.
is_member() { awk '$1 == "bond" {print $4} $1 == "bridge" {print $3}' "$STATE" 2>/dev/null | tr ',' '\n' | grep -qx "$1"; }
is_parent() { awk '$1 == "vlan" {print $3}' "$STATE" 2>/dev/null | grep -qx "$1"; }
free() { for n in "$@"; do is_member "$n" || is_parent "$n" || echo "$n"; done; }
# "a b c" -> "a, b, c" for a debconf choice list.
choices() { echo "$*" | sed 's/ /, /g'; }
next_name() {
	n=0
	while [ -e "$SYS/$1$n" ] || grep -q "^[a-z]* $1$n " "$STATE" 2>/dev/null; do
		n=$((n + 1))
	done
	echo "$1$n"
}
# The device the installer really uses for name: a bridge that could not
# be created is stood in for by its first member.
installer_dev() {
	s=$(awk -v n="$1" '$1 == "standin" && $2 == n {print $3}' "$STATE" 2>/dev/null)
	if [ -n "$s" ]; then
		echo "$s"
		return
	fi
	p=$(awk -v n="$1" '$1 == "vlan" && $2 == n {print $3 " " $4}' "$STATE" 2>/dev/null)
	if [ -n "$p" ]; then
		echo "$(installer_dev "${p% *}").${p#* }"
		return
	fi
	echo "$1"
}
describe() {
	awk -v n="$1" '
		$2 == n && $1 == "bond" {gsub(",", "+", $4); print ($3 == "802.3ad" ? "LACP" : $3) " bond of " $4}
		$2 == n && $1 == "bridge" {gsub(",", "+", $3); print "bridge of " $3}
		$2 == n && $1 == "vlan" {print "VLAN " $4 " on " $3}' "$STATE" 2>/dev/null
}
summary() {
	s=""
	for k in bond bridge vlan; do
		for n in $(names $k); do
			s="$s${s:+; }$n ($(describe "$n"))"
		done
	done
	echo "${s:-none - the network cards are used as they are}"
}
# Multiselect from the given devices into $members (a,b,c).
pick_members() {
	db_subst fwos/netconf-members CHOICES "$(choices "$@")"
	db_set fwos/netconf-members ""
	db_fset fwos/netconf-members seen false
	db_input critical fwos/netconf-members || true
	db_go || return 1
	db_get fwos/netconf-members
	members=$(echo "$RET" | sed 's/, */,/g')
	[ -n "$members" ] || { msg "Select at least one interface."; return 1; }
}

add_bond() {
	set -- $(free $(nics))
	[ $# -gt 0 ] || { msg "There is no free network card for a bond."; return; }
	db_subst fwos/netconf-members WHAT "LACP bond"
	pick_members "$@" || return
	name=$(next_name bond)
	# LACP needs each link's speed; virtual NICs (virtio) report none,
	# and their LACP bond never comes up: use active-backup there.
	mode=802.3ad
	for m in $(echo "$members" | tr ',' ' '); do
		ip link set "$m" up
	done
	sleep "${FWOS_LINK_WAIT:-3}"
	for m in $(echo "$members" | tr ',' ' '); do
		[ "$(cat "$SYS/$m/carrier" 2>/dev/null)" = 1 ] || continue
		case "$(cat "$SYS/$m/speed" 2>/dev/null)" in
		"" | -* | *[!0-9]* | 0) mode=active-backup ;;
		esac
	done
	if [ "$mode" != 802.3ad ]; then
		note "These network cards do not report their link speed (virtual NICs, e.g. VirtIO), which LACP needs: $name is created as an active-backup bond instead. On physical NICs LACP is used."
	fi
	modprobe bonding max_bonds=0 >/dev/null 2>&1
	if ! { ip link add "$name" type bond && echo "$mode" > "$SYS/$name/bonding/mode"; }; then
		ip link del "$name" >/dev/null 2>&1
		msg "Could not create $name: the bonding driver did not load."
		return
	fi
	echo 100 > "$SYS/$name/bonding/miimon" 2>/dev/null
	if [ "$mode" = 802.3ad ]; then
		echo fast > "$SYS/$name/bonding/lacp_rate" 2>/dev/null
		echo layer3+4 > "$SYS/$name/bonding/xmit_hash_policy" 2>/dev/null
	fi
	for m in $(echo "$members" | tr ',' ' '); do
		ip link set "$m" down
		echo "+$m" > "$SYS/$name/bonding/slaves"
	done
	ip link set "$name" up
	echo "bond $name $mode $members" >> "$STATE"
	log "bond $name $mode $members"
}

add_bridge() {
	set -- $(free $(nics) $(names bond))
	[ $# -gt 0 ] || { msg "There is no free network card or bond for a bridge."; return; }
	db_subst fwos/netconf-members WHAT "bridge"
	pick_members "$@" || return
	name=$(next_name br)
	echo "bridge $name $members" >> "$STATE"
	# Debian's installer has no bridge driver; the ISO brings it along.
	[ -d "${FWOS_MODULES:-/sys/module}/bridge" ] || { modprobe stp; insmod "$FWOS/modules/bridge.ko"; } >/dev/null 2>&1
	if ip link add "$name" type bridge; then
		echo 0 > "$SYS/$name/bridge/stp_state" 2>/dev/null
		echo 0 > "$SYS/$name/bridge/forward_delay" 2>/dev/null
		for m in $(echo "$members" | tr ',' ' '); do
			ip link set "$m" master "$name"
			ip link set "$m" up
		done
		ip link set "$name" up
		log "bridge $name $members"
		return
	fi
	first=${members%%,*}
	log "bridge $name: no bridge driver, $first stands in"
	echo "standin $name $first" >> "$STATE"
	ip link set "$first" up
	note "The bridge driver could not be loaded. During installation $name uses $first directly (same network); $name itself is created when Bentara OS starts."
}

add_vlan() {
	set -- $(for n in $(nics) $(names bond); do is_member "$n" || echo "$n"; done) $(names bridge)
	[ $# -gt 0 ] || { msg "There is no interface for a VLAN."; return; }
	db_subst fwos/netconf-parent CHOICES "$(choices "$@")"
	db_fset fwos/netconf-parent seen false
	db_input critical fwos/netconf-parent || true
	db_go || return
	db_get fwos/netconf-parent
	parent=$RET
	while :; do
		db_set fwos/netconf-vlan-id ""
		db_fset fwos/netconf-vlan-id seen false
		db_input critical fwos/netconf-vlan-id || true
		db_go || return
		db_get fwos/netconf-vlan-id
		id=$(echo "$RET" | tr -d ' ')
		case "$id" in
		"" | *[!0-9]*) ;;
		*) if [ "$id" -ge 1 ] && [ "$id" -le 4094 ]; then
			break
		fi ;;
		esac
		msg "\"$RET\" is not a VLAN ID: enter a number from 1 to 4094."
	done
	if grep -q "^vlan $parent.$id " "$STATE" 2>/dev/null; then
		msg "VLAN $id on $parent already exists."
		return
	fi
	echo "vlan $parent.$id $parent $id" >> "$STATE"
	dev=$(installer_dev "$parent")
	ip link set "$dev" up
	ip link add link "$dev" name "$dev.$id" type vlan id "$id"
	ip link set "$dev.$id" up
	log "vlan $parent.$id on $dev"
}

remove() {
	set -- $(names bond) $(names bridge) $(names vlan)
	[ $# -gt 0 ] || { msg "Nothing has been configured yet."; return; }
	db_subst fwos/netconf-delete CHOICES "$(choices "$@")"
	db_fset fwos/netconf-delete seen false
	db_input critical fwos/netconf-delete || true
	db_go || return
	db_get fwos/netconf-delete
	name=$RET
	users=$(awk -v n="$name" '
		$1 == "vlan" && $3 == n {print $2}
		$1 == "bridge" {k = split($3, m, ","); for (i = 1; i <= k; i++) if (m[i] == n) print $2}' "$STATE" | tr '\n' ' ')
	if [ -n "$users" ]; then
		msg "$name is used by ${users% }: remove that first."
		return
	fi
	kind=$(awk -v n="$name" '$2 == n && $1 != "standin" {print $1}' "$STATE")
	if [ "$kind" = bond ]; then
		for m in $(awk -v n="$name" '$1 == "bond" && $2 == n {print $4}' "$STATE" | tr ',' ' '); do
			echo "-$m" > "$SYS/$name/bonding/slaves" 2>/dev/null
		done
	fi
	ip link del "$(installer_dev "$name")" >/dev/null 2>&1
	grep -v "^[a-z]* $name " "$STATE" > "$STATE.new"
	mv "$STATE.new" "$STATE"
	log "removed $name"
}

network_menu() {
	while :; do
		db_subst fwos/netconf CURRENT "$(summary)"
		db_set fwos/netconf done
		db_fset fwos/netconf seen false
		db_input critical fwos/netconf || true
		db_go || return
		db_get fwos/netconf
		case "$RET" in
		vlan) add_vlan ;;
		bridge) add_bridge ;;
		bond) add_bond ;;
		remove) remove ;;
		*) return ;;
		esac
	done
}

touch "$STATE"
grep -q "fwos/netconf=true" "${FWOS_CMDLINE:-/proc/cmdline}" 2>/dev/null && network_menu
[ -n "$(nics)" ] || exit 0

while :; do
	# Management interface: VLANs, bridges and bonds first, then the
	# network cards that are not inside one.
	set -- $(names vlan) $(names bridge) $(for b in $(names bond); do is_member "$b" || echo "$b"; done) \
		$(for n in $(nics); do is_member "$n" || echo "$n"; done)
	labels=""
	for n in "$@"; do
		d=$(describe "$n")
		[ -n "$d" ] || d=$(cat "$SYS/$n/address" 2>/dev/null)
		labels="$labels${labels:+, }$n - $d"
	done
	dev=$1
	if [ $# -gt 1 ]; then
		db_subst fwos/mgmt-iface CHOICES "$labels"
		db_fset fwos/mgmt-iface seen false
		db_input critical fwos/mgmt-iface || true
		# Back opens Network Configuration.
		if ! db_go; then
			network_menu
			continue
		fi
		db_get fwos/mgmt-iface
		dev=${RET%% *}
	fi
	db_set fwos/ip-method manual
	db_fset fwos/ip-method seen false
	db_input critical fwos/ip-method || true
	if ! db_go; then
		network_menu
		continue
	fi
	break
done
db_get fwos/ip-method
method=$RET
if [ "$method" = dhcp ]; then
	db_set netcfg/disable_autoconfig false
else
	db_set netcfg/disable_autoconfig true
fi
db_fset netcfg/disable_autoconfig seen true
db_set netcfg/choose_interface "$(installer_dev "$dev")"
db_fset netcfg/choose_interface seen true
db_set netcfg/use_vlan false
db_fset netcfg/use_vlan seen true
log "management $dev ($(installer_dev "$dev")), $method"

# netcfg takes every link down while it looks for a cable and brings up
# only the chosen one: keep the bonds, bridges, their members and VLAN
# parents up until the installation is under way.
links=$(awk '$1 == "bond" {print $2 " " $4} $1 == "bridge" {print $2 " " $3} $1 == "vlan" {print $2 " " $3}' "$STATE" | tr ', ' '\n\n' | sort -u)
if [ -n "$links" ]; then
	devs=$(for l in $links; do installer_dev "$l"; done | sort -u)
	(
		i=0
		while [ "$i" -lt "${FWOS_KEEPUP_MAX:-3600}" ] && [ ! -e "${FWOS_TARGET:-/target}/etc/fstab" ]; do
			for d in $devs; do
				ip link set "$d" up
			done
			sleep 1
			i=$((i + 1))
		done
	) </dev/null >/dev/null 2>&1 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- &
fi

{
	awk '$1 == "bond" {print "BOND=" $2 " " $3 " " $4} $1 == "bridge" {print "BRIDGE=" $2 " " $3}' "$STATE"
	[ "$(installer_dev "$dev")" = "$dev" ] || echo "MGMT=$dev"
} > "$FWOS/netconf"

# Run again from the main menu after netcfg configured the network: the
# main menu goes on past netcfg (udpkg keeps it configured), so the new
# choice is applied here, after dropping the addresses of the old setup.
# Go Back in netcfg returns to the main menu.
if awk '/^Package: netcfg$/ {p = 1} p && /^Status:/ {print; exit} /^$/ {p = 0}' \
	"${FWOS_STATUS:-/var/lib/dpkg/status}" 2>/dev/null | grep -q ' installed$'; then
	for d in "$SYS"/*; do
		[ "${d##*/}" = lo ] || ip addr flush dev "${d##*/}"
	done
	netcfg
	rc=$?
	log "netcfg run again: exit $rc"
	[ "$rc" != 10 ] || exit 10
fi
exit 0
