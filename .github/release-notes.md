## Unduhan

| File | Untuk |
|---|---|
| `bentara-os-@VERSION@-offline-amd64.iso` | **Instalasi baru tanpa internet** (±850 MB): VM Proxmox atau bare metal; berisi semua paket + firmware NIC/RAID |
| `bentara-os-@VERSION@-installer-amd64.iso` | **Instalasi baru** (±70 MB), paket diunduh saat instalasi: butuh internet |
| `fwos-@VERSION@.tar.gz` | Pasang di Debian 13 yang sudah ada (`sh deploy/install.sh`) |
| `*.sha256` | Checksum: `sha256sum -c <file>.sha256` |

Kedua ISO (BIOS & UEFI, bisa ditulis ke USB) punya alur yang sama. Installer menanyakan langkah demi langkah: NIC manajemen (bila lebih dari satu), IP perangkat, gateway, DNS, password root, jaringan yang boleh mengelola, password panel web, disk tujuan (bila lebih dari satu), dan konfirmasi disk. Setelah reboot Bentara OS langsung aktif tanpa wizard: buka `https://<ip>:8443` atau `ssh root@<ip>`; interface lain, rule, VPN dan IDS diatur dari panel.

**Sudah terpasang?** Tidak perlu install ulang: `fwctl update` (dari versi ≤ 0.10.1 sekali manual dulu, lihat [Update tanpa install ulang](https://github.com/Saypul/fwos#update-tanpa-install-ulang)).

Langkah uji: [docs/TESTING.md](https://github.com/Saypul/fwos/blob/main/docs/TESTING.md) · Fitur & konsep: [README](https://github.com/Saypul/fwos#fitur)

Dibangun otomatis oleh GitHub Actions dari tag ini.
