## Unduhan

| File | Untuk |
|---|---|
| `fwos-@VERSION@-installer-amd64.iso` | **Instalasi baru** di VM Proxmox / bare metal (BIOS & UEFI, bisa ditulis ke USB) |
| `fwos-@VERSION@.tar.gz` | Pasang di Debian 13 yang sudah ada (`sh deploy/install.sh`) |
| `*.sha256` | Checksum: `sha256sum -c <file>.sha256` |

ISO adalah installer Debian 13 netboot + preseed: **VM butuh internet selama instalasi**. Installer hanya menanyakan password root dan konfirmasi disk; setelah reboot, wizard setup di console mengatur jaringan dan password panel.

Langkah uji: [docs/TESTING.md](https://github.com/Saypul/fwos/blob/main/docs/TESTING.md) · Fitur & konsep: [README](https://github.com/Saypul/fwos#fitur)

Dibangun otomatis oleh GitHub Actions dari tag ini.
