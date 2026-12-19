# Panduan uji fwos di VM

Urutan uji untuk ISO dari halaman Releases (`-offline-` atau `-installer-`; alurnya sama). Bagian yang **belum pernah dijalankan di Debian 13 sungguhan** ditandai ⚠️ — di situlah masalah paling mungkin muncul; tolong catat hasilnya dengan teliti.

Jika ada yang gagal, kirim: langkah ke berapa, foto/salinan layar, dan output perintah diagnosa di bagian akhir.

## 0. Persiapan VM (Proxmox)

- 2 vCPU, RAM 2 GB (cukup 1 GB bila IDS tidak diuji), disk 8 GB, BIOS default (SeaBIOS). Uji juga UEFI (OVMF) bila sempat.
- `net0` VirtIO, tempel ke bridge tempat fwos dikelola. ISO online: dari IP fwos harus ada akses internet. ISO offline: uji juga dengan internet diputus (mis. gateway palsu).
- Untuk menguji pilihan NIC & disk seperti di bare metal: tambah `net1` dan disk kedua **sebelum** instalasi.
- Untuk uji fungsi firewall (langkah 4 dst.) siapkan `net1` VirtIO dan satu VM klien kecil di belakangnya.

## 1. Instalasi dari ISO ⚠️

| # | Cek | Harapan |
|---|---|---|
| 1.1 | Boot ISO (BIOS) | Splash hitam Bentara OS, judul "Bentara OS installer", hanya 4 entri (Install Bentara OS, Network Configuration, expert mode, Rescue mode; tanpa menu Debian/Help), *Install Bentara OS* terpilih, jalan sendiri setelah 10 detik |
| 1.2 | Boot ISO (UEFI) | Menu GRUB dengan splash Bentara dan 4 entri yang sama, default *Install Bentara OS* setelah 10 detik |
| 1.3 | Instalasi berjalan | Bahasa, keyboard, zona waktu, mirror **tidak** ditanyakan |
| 1.4 | ⚠️ Pilih interface | Hanya bila >1 NIC: layar *Management interface* (nama + MAC), lalu *How is the IP address set?* Manual/DHCP. Debian **tidak** menanyakan NIC lagi |
| 1.5 | ⚠️ Jaringan | Manual: ditanya **IP address**, gateway, name server. Isi IP tetap fwos, mis. `192.168.1.50/24` |
| 1.6 | ⚠️ Password root | **Ditanyakan** (dua kali) |
| 1.7 | ⚠️ Akses manajemen | Layar "Jaringan yang boleh mengakses SSH dan panel web fwos" muncul, terisi subnet IP tadi. Isian `bogus` → pesan "Isian tidak valid", ditanya ulang |
| 1.8 | ⚠️ Password panel | Ditanya dua kali; < 10 karakter atau beda → pesan error, ditanya ulang |
| 1.9 | ⚠️ Pilih disk | Hanya bila >1 disk: daftar disk muncul |
| 1.10 | ⚠️ Disk | Layar konfirmasi "Write the changes to disks?" **muncul** dan menyebut disk yang benar |
| 1.11 | ⚠️ Boot loader (BIOS) | Ditanya lokasi GRUB; pilih disk dari 1.9 (UEFI: tidak ditanya) |
| 1.12 | ⚠️ ISO offline | Tidak ada pesan gagal unduh / mirror; paket fwos terpasang dari disc |
| 1.13 | ⚠️ Pertanyaan lain | Catat **setiap** layar yang muncul selain di atas (mode priority=high bisa memunculkan pertanyaan tak terduga) |
| 1.14 | Selesai | Reboot otomatis ke sistem terpasang (lepas ISO bila boot ke installer lagi) |

Pilihan *DHCP* di 1.4: langkah 1.5 dilewati, IP dari DHCP dipakai.

Entri **Network Configuration** (diuji 2026-12-19 di QEMU/KVM, 3 NIC VirtIO: bond + bridge, DHCP dan IP manual lewat bond, instalasi penuh sampai config di sistem terpasang; belum diuji: VLAN ber-tag sungguhan, LACP dengan switch fisik). NIC VirtIO tidak melaporkan kecepatan, jadi bond di N.2 menjadi **active-backup** dengan catatan; di NIC fisik tetap LACP:

| # | Cek | Harapan |
|---|---|---|
| N.1 | Menu muncul setelah deteksi NIC | *Network Configuration*, "Configured so far: none ...", 5 pilihan, *Finish and continue* terpilih |
| N.2 | Add LACP bond → centang `ens18`, `ens19` | Kembali ke menu, tertulis `bond0 (LACP bond of ens18+ens19)`; di VM VirtIO: catatan "do not report their link speed", lalu `bond0 (active-backup bond of ...)` |
| N.3 | Add VLAN → `bond0`, ID `abc` lalu `20` | `abc` ditolak dengan pesan; lalu `bond0.20 (VLAN 20 on bond0)` |
| N.4 | Add bridge → `ens20` | `br0 (bridge of ens20)`, tanpa pesan "bridge driver could not be loaded" |
| N.5 | Remove → `bond0` | Ditolak: "bond0 is used by bond0.20" |
| N.6 | Finish → Management interface | Daftar `bond0.20`, `br0`, `bond0` (ens18/19/20 tidak ada); pilih `bond0.20`; *Go Back* membuka menu lagi |
| N.7 | Manual, IP di VLAN 20 | Instalasi lanjut seperti biasa, paket terunduh lewat VLAN |
| N.8 | Setelah reboot | `ip -d link`: `bond0` mode 802.3ad dengan ens18+ens19, `bond0.20` ber-IP tadi, `br0` dengan ens20; panel → Jaringan → Bond & bridge menampilkan bond0 dan br0, interface `mgmt` = bond0 VLAN 20 |
| N.9 | Setelah IP diambil, *Go Back* ke menu utama → *Network Configuration* lagi → ganti interface (mis. bond0) | Menu terbuka lagi (bukan "Installation step failed"); "Configure the network" langsung jalan untuk interface baru, IP lama hilang dari NIC lama (diuji QEMU 2026-12-20) |

Setelah ISO offline terpasang: `apt-cache policy suricata` dan `cat /etc/apt/sources.list.d/debian.sources` → sumber online `deb.debian.org` sudah terisi untuk update nanti.

## 2. Boot pertama ⚠️

| # | Cek | Harapan |
|---|---|---|
| 2.1 | ⚠️ Console VGA (tty1) | **Tidak** ada wizard; sekilas "Konfigurasi bawaan ditemukan … Selesai", lalu layar login |
| 2.2 | Layar login | Menampilkan IP fwos, `Panel web : https://<ip>:8443` dan `SSH : ssh root@<ip>` |
| 2.3 | ⚠️ Panel web | Dari jaringan yang diizinkan, panel terbuka dan login dengan password panel berhasil |
| 2.4 | ⚠️ SSH | `ssh root@<ip>` dengan password root berhasil dari jaringan yang diizinkan; dari IP lain timeout |
| 2.5 | Reboot | Tetap tanpa wizard, IP sama |

Bila wizard muncul juga, berarti jawaban installer tidak tersimpan: jawab wizardnya, lalu kirim `cat /etc/fwos/installer-net` dan `ls -l /etc/fwos`.

## 3. Sistem setelah setup ⚠️

Jalankan sebagai root:

```sh
systemctl is-active systemd-networkd fwos-firewall fwos-web     # semua "active"
networkctl                                                     # NIC manajemen "routable"/"configured"
ip -br addr; ip route                                          # alamat & gateway sesuai wizard
nft list table inet fwos | head -40                            # ruleset fwos ada
resolvectl status | head                                       # DNS dari wizard
```

## 4. Panel web

| # | Cek | Harapan |
|---|---|---|
| 4.1 | Buka `https://<ip>:8443` dari jaringan yang diizinkan | Peringatan sertifikat (self-signed) → halaman login |
| 4.2 | Dari jaringan lain | Tidak bisa terhubung (di-drop) |
| 4.3 | Login | Password salah 5× → dikunci 5 menit |
| 4.4 | Dashboard | Interface "up", alamat benar |

## 5. Firewall & commit-confirm

| # | Cek | Harapan |
|---|---|---|
| 5.1 | Rules → tambah rule (mis. blokir ping dari klien), Terapkan | Diff tampil; setelah terapkan ada banner hitung mundur |
| 5.2 | Konfirmasi | Banner hilang, rule berlaku; counter "Hit" bertambah saat dicoba |
| 5.3 | Terapkan perubahan lalu **jangan** konfirmasi | Setelah waktu habis, konfigurasi kembali sendiri |
| 5.4 | Terapkan, lalu **reboot** sebelum konfirmasi | Setelah boot, konfigurasi lama yang aktif |
| 5.5 | Jaringan → ganti zona `core` jadi `wan` | Pesan "Zona core diganti nama menjadi wan; N referensi..." |

## 6. Monitoring

- Trafik: grafik terisi ±10 detik setelah panel berjalan; hover menampilkan nilai.
- Log: koneksi yang diblokir muncul dalam beberapa detik; tombol **Blokir** menambah blokir manual.

## 7. Blocklist

- Blocklist → *Perbarui sekarang*: feed Spamhaus status **OK**, jumlah prefix > 1000.
- Blokir manual IP klien uji → klien tidak bisa keluar; *Cabut* → normal lagi.
- Mencoba memblokir IP gateway/manajemen → ditolak.

## 8. VPN WireGuard ⚠️ (`wg-quick@wg0`)

1. Konfigurasi → aktifkan `wireguard` (lihat contoh di README), Terapkan, Konfirmasi.
2. Di VyOS: port-forward UDP 51820 + route subnet tunnel (snippet ada di menu VPN).
3. VPN → Tambah peer → scan QR dari aplikasi WireGuard di HP → Terapkan.
4. Harapan: status peer **online**, HP bisa membuka panel lewat VPN.
5. Tambah peer kedua → peer pertama **tidak** terputus.

Diagnosa: `systemctl status wg-quick@wg0`, `wg show`.

## 9. IDS / IPS ⚠️ (butuh RAM ≥ 2 GB)

1. Konfigurasi → `ids.enabled: true`, mulai dengan `mode: ids`. Terapkan.
2. IDS → "Rule" bertambah ke ±50.000 setelah beberapa menit (unduh ET Open).
3. Uji alert dari klien: `curl http://testmynids.org/uid/index.html` → alert "GPL ATTACK_RESPONSE id check returned root".
4. Ganti ke `mode: ips` → internet klien tetap jalan; `systemctl stop fwos-suricata` → internet **tetap** jalan (fail-open).

Diagnosa: `systemctl status fwos-suricata`, `journalctl -u fwos-suricata -n 50`, `free -m`.

## Perintah diagnosa (lampirkan saat melapor)

```sh
fwctl status
systemctl --failed
journalctl -b -p warning --no-pager | tail -50
journalctl -u fwos-web -u fwos-firewall -u fwos-setup -b --no-pager | tail -50
networkctl; ip -br addr; ip route
nft list ruleset | head -80
```
