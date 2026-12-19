#!/bin/sh
# Runs in the Debian installer (partman/early_command): after the network
# and root password are set and before the disk is touched, ask fwos's own
# questions. Answers go to /fwos for install-target.sh. On any problem
# nothing is written and the first-boot wizard asks instead.
. /usr/share/debconf/confmodule
debconf-loadtemplate fwos /fwos/fwos.templates || exit 0
db_settitle fwos/title

fail() {
	db_subst fwos/error MSG "$1"
	db_fset fwos/error seen false
	db_input critical fwos/error || true
	db_go || true
}

cidr=$(ip -4 addr 2>/dev/null | sed -n 's/.*inet \([0-9.]*\/[0-9]*\).*/\1/p' | grep -v '^127\.' | head -n1)
if [ -z "$cidr" ] && db_get netcfg/get_ipaddress; then
	case "$RET" in */*) cidr=$RET ;; esac
fi
def=$(/fwos/fwctl netcheck "$cidr" 2>/dev/null)
db_get fwos/mgmt-allow
[ -n "$RET" ] || db_set fwos/mgmt-allow "$def"

while :; do
	db_fset fwos/mgmt-allow seen false
	db_input critical fwos/mgmt-allow || true
	db_go || exit 0
	db_get fwos/mgmt-allow
	if allow=$(/fwos/fwctl netcheck "$RET" 2>/dev/null); then
		break
	fi
	fail "\"$RET\" is not a valid CIDR network, e.g. 192.168.1.0/24."
done

while :; do
	db_set fwos/web-password ""
	db_set fwos/web-password-again ""
	db_fset fwos/web-password seen false
	db_fset fwos/web-password-again seen false
	db_input critical fwos/web-password || true
	db_input critical fwos/web-password-again || true
	db_go || exit 0
	db_get fwos/web-password
	p1=$RET
	db_get fwos/web-password-again
	p2=$RET
	if [ ${#p1} -lt 10 ]; then
		fail "The password is too short: at least 10 characters."
	elif [ "$p1" != "$p2" ]; then
		fail "The two passwords differ. Please try again."
	else
		break
	fi
done
db_set fwos/web-password ""
db_set fwos/web-password-again ""

umask 077
printf '%s\n' "$allow" > /fwos/mgmt-allow
printf '%s\n' "$p1" > /fwos/webpass
exit 0
