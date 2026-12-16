#!/bin/sh
# Runs inside the freshly installed system (preseed late_command, in-target)
# and turns the minimal Debian into fwos.
set -eu
SRC=/tmp/fwos

install -m 0755 "$SRC/fwctl" /usr/local/bin/fwctl
install -d -m 0700 /etc/fwos
install -m 0644 "$SRC"/deploy/*.service /etc/systemd/system/
install -d /usr/share/doc/fwos
install -m 0644 "$SRC/README.md" "$SRC/config.example.yaml" /usr/share/doc/fwos/

# fwos owns nftables and runs Suricata itself; the stock units would flush
# the ruleset / start a second Suricata.
for unit in nftables.service suricata.service; do
	systemctl disable "$unit" 2>/dev/null || true
	systemctl mask "$unit"
done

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
fwos \n (\l)

Belum dikonfigurasi? Login sebagai root lalu jalankan: fwctl setup
Panel web: https://<ip-firewall>:8443

ISSUE
