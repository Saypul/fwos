#!/bin/sh
# Runs inside the freshly installed system (preseed late_command, in-target)
# and turns the minimal Debian into fwos.
set -eu
SRC=/tmp/fwos

# Offline ISO: fwos's packages come from the flat repo on the disc, using
# only that source so nothing tries the network.
if [ -d "$SRC/repo" ]; then
	echo "deb [trusted=yes] file:$SRC/repo ./" > "$SRC/local.list"
	mkdir -p "$SRC/parts"
	set -- -o Dir::Etc::SourceList="$SRC/local.list" -o Dir::Etc::SourceParts="$SRC/parts"
	apt-get "$@" update
	# shellcheck disable=SC2046
	DEBIAN_FRONTEND=noninteractive apt-get "$@" install -y --no-install-recommends $(cat "$SRC/packages.txt")
	set --
	# Online sources for later 'apt update && apt upgrade'.
	sed -i 's/^deb cdrom:/# deb cdrom:/' /etc/apt/sources.list 2>/dev/null || true
	if ! grep -rqs '^[^#]*http' /etc/apt/sources.list /etc/apt/sources.list.d/; then
		cat > /etc/apt/sources.list.d/debian.sources <<'SOURCES'
Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main non-free-firmware
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: http://security.debian.org/debian-security
Suites: trixie-security
Components: main non-free-firmware
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
SOURCES
	fi
fi

install -m 0755 "$SRC/fwctl" /usr/local/bin/fwctl
install -d -m 0700 /etc/fwos
install -m 0644 "$SRC"/deploy/*.service /etc/systemd/system/
install -d /usr/share/doc/fwos
install -m 0644 "$SRC/README.md" "$SRC/config.example.yaml" /usr/share/doc/fwos/

# fwos owns nftables and runs Suricata itself; the stock units would flush
# the ruleset / start a second Suricata, keepalived or conntrackd.
for unit in nftables.service suricata.service keepalived.service conntrackd.service openvpn.service snmpd.service; do
	systemctl disable "$unit" 2>/dev/null || true
	systemctl mask "$unit"
done
# FRR runs only when routing: is configured (fwctl apply enables it).
systemctl disable frr.service 2>/dev/null || true

# Remember the address the installer used (in-target shares the
# installer's network namespace) so the wizard can offer it as the
# firewall's management IP.
dev=$(ip -4 route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
[ -n "$dev" ] || dev=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $2; exit}')
if [ -n "$dev" ]; then
	{
		echo "DEV=$dev"
		echo "MAC=$(cat "/sys/class/net/$dev/address" 2>/dev/null)"
		echo "ADDR=$(ip -4 -o addr show dev "$dev" scope global | awk '{print $4; exit}')"
		echo "GATEWAY=$(ip -4 route show default dev "$dev" | awk '{print $3; exit}')"
		# The installer's resolv.conf holds the DNS asked during install;
		# the target's may already point at systemd-resolved's stub.
		for f in "$SRC/resolv.conf" /etc/resolv.conf; do
			if [ -s "$f" ]; then
				echo "DNS=$(awk '/^nameserver/{printf "%s ", $2}' "$f")"
				break
			fi
		done
		# Bonds and bridges from Network Configuration (netconf.sh), and
		# the management interface when the installer stood in for it.
		cat "$SRC/netconf" 2>/dev/null || true
	} > /etc/fwos/installer-net
fi

# Answers from the installer's fwos questions (ask.sh): write config.yaml
# and the web password so first boot applies them without a wizard. If
# anything is missing, the first-boot wizard asks instead.
if [ -s "$SRC/mgmt-allow" ] && [ -s "$SRC/webpass" ] && /usr/local/bin/fwctl init -allow "$(cat "$SRC/mgmt-allow")"; then
	p=$(cat "$SRC/webpass")
	printf '%s\n%s\n' "$p" "$p" | /usr/local/bin/fwctl passwd >/dev/null 2>&1 || rm -f /etc/fwos/config.yaml /etc/fwos/admin.pass
fi
rm -f "$SRC/webpass"

# Root logs in over SSH with the installer password, like a FortiGate's
# admin account; the firewall only lets management.allow reach port 22.
install -d /etc/ssh/sshd_config.d
printf 'PermitRootLogin yes\n' > /etc/ssh/sshd_config.d/fwos.conf

# Networking moves from the installer's ifupdown/DHCP setup to
# systemd-networkd, configured by the first-boot wizard.
systemctl disable networking.service 2>/dev/null || true
if [ -f /etc/network/interfaces ]; then
	mv /etc/network/interfaces /etc/network/interfaces.installer
fi
systemctl enable systemd-networkd.service systemd-resolved.service \
	fwos-firewall.service fwos-web.service fwos-setup.service

# Persistent journal so the log viewer survives reboots.
install -d /var/log/journal

# Short boot menu; console on serial too (Proxmox "serial0" / IPMI SOL).
# tty0 last so VGA stays the main console.
sed -i -e 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=3/' \
	-e 's/^GRUB_CMDLINE_LINUX=.*/GRUB_CMDLINE_LINUX="console=ttyS0,115200n8 console=tty0"/' /etc/default/grub
update-grub

cat > /etc/issue <<'ISSUE'
Bentara OS - Next-Generation Firewall
\n (\l)   IP: \4

Panel web : https://\4:8443
SSH       : ssh root@\4
Belum dikonfigurasi? Login sebagai root lalu jalankan: fwctl setup

ISSUE

# Shown after SSH/console login instead of Debian's licence note.
cat > /etc/motd <<'MOTD'

Bentara OS - Next-Generation Firewall (berbasis Debian 13)
Panel web port 8443 · CLI: fwctl (tanpa argumen untuk bantuan)

MOTD
