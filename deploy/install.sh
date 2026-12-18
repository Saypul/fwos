#!/bin/sh
# Install fwos on a fresh Debian 13 VM. Run as root from the unpacked release:
#   sh deploy/install.sh
set -eu
cd "$(dirname "$0")/.."

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ -x bin/fwctl ] || { echo "bin/fwctl missing - run 'make' first"; exit 1; }

apt-get update
apt-get install -y --no-install-recommends nftables iproute2 systemd-resolved wireguard-tools suricata suricata-update dnsmasq-base chrony keepalived conntrackd strongswan-swanctl charon-systemd openvpn unattended-upgrades snmpd frr

install -m 0755 bin/fwctl /usr/local/bin/fwctl
install -d -m 0700 /etc/fwos
if [ ! -f /etc/fwos/config.yaml ]; then
	install -m 0600 examples/config.yaml /etc/fwos/config.yaml
	echo ">> /etc/fwos/config.yaml created from example - EDIT IT before applying"
fi
install -d /usr/share/doc/fwos && install -m 0644 README.md /usr/share/doc/fwos/README.md
install -m 0644 deploy/*.service /etc/systemd/system/

# Debian's own nftables.service flushes the whole ruleset at boot; fwos owns it now.
systemctl disable --now nftables.service 2>/dev/null || true
systemctl mask nftables.service
# Suricata is run by fwos-suricata.service (NFQUEUE/af-packet chosen by fwos).
systemctl disable --now suricata.service 2>/dev/null || true
systemctl mask suricata.service
# keepalived, conntrackd and snmpd run as fwos-ha, fwos-conntrackd and fwos-snmpd with fwos's config.
systemctl disable --now keepalived.service conntrackd.service snmpd.service 2>/dev/null || true
systemctl mask keepalived.service conntrackd.service snmpd.service
# FRR runs only when routing: is configured (fwctl apply enables it).
systemctl disable --now frr.service 2>/dev/null || true

systemctl daemon-reload
systemctl enable fwos-firewall.service fwos-web.service systemd-networkd.service systemd-resolved.service

[ -f /etc/fwos/admin.pass ] || echo ">> set the web UI password: fwctl passwd"
cat <<'MSG'

fwos installed. Next steps (do them from the Proxmox console, not SSH):
  1. nano /etc/fwos/config.yaml        # interfaces, routes, management.allow
  2. fwctl validate
  3. fwctl passwd
  4. fwctl apply -confirm 0
  5. systemctl disable networking && mv /etc/network/interfaces /etc/network/interfaces.old
  6. reboot
Web UI: https://<firewall-ip>:8443
MSG
