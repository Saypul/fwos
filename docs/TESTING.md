# Panduan uji fwos di VM

Urutan uji untuk ISO dari halaman Releases. Bagian yang **belum pernah dijalankan di Debian 13 sungguhan** ditandai ⚠️ — di situlah masalah paling mungkin muncul; tolong catat hasilnya dengan teliti.

Jika ada yang gagal, kirim: langkah ke berapa, foto/salinan layar, dan output perintah diagnosa di bagian akhir.

## 0. Persiapan VM (Proxmox)

- 2 vCPU, RAM 2 GB (cukup 1 GB bila IDS tidak diuji), disk 8 GB, BIOS default (SeaBIOS). Uji juga UEFI (OVMF) bila sempat.
- `net0` VirtIO. **Saat instalasi** tempel ke bridge yang punya DHCP + internet.
- Untuk uji fungsi firewall (langkah 4 dst.) siapkan `net1` VirtIO dan satu VM klien kecil di belakangnya.

## 1. Instalasi dari ISO ⚠️

| # | Cek | Harapan |
|---|---|---|
| 1.1 | Boot ISO (BIOS) | Menu "Debian GNU/Linux installer", entri **Install fwos** terpilih, jalan sendiri setelah 10 detik |
| 1.2 | Boot ISO (UEFI) | Menu GRUB dengan 4 entri fwos, default *Install fwos* setelah 10 detik |
| 1.3 | Instalasi berjalan | Bahasa, keyboard, zona waktu, mirror **tidak** ditanyakan |
| 1.4 | ⚠️ Password root | **Ditanyakan** (dua kali) |
| 1.5 | ⚠️ Disk | Layar konfirmasi "Write the changes to disks?" **muncul** dan menyebut disk yang benar |
| 1.6 | Selesai | Reboot otomatis ke sistem terpasang (lepas ISO bila boot ke installer lagi) |

Tanpa DHCP: pilih *Install fwos, jaringan installer diisi manual* — installer menanyakan IP/gateway/DNS.

## 2. Boot pertama & wizard ⚠️

| # | Cek | Harapan |
|---|---|---|
| 2.1 | ⚠️ Console VGA (tty1) | Wizard "=== fwos: setup awal ===" muncul otomatis, NIC terdeteksi terdaftar |
| 2.1b | ⚠️ Bawaan dari installer | "Installer tadi memakai IP ..." tampil; NIC, IP, gateway, DNS terisi di `[kurung]` (cek `cat /etc/fwos/installer-net` bila kosong) |
| 2.2 | Isian salah | Mis. alamat `192.168.1.0/24` → pesan "itu alamat jaringan", pertanyaan diulang |
| 2.3 | Password admin | Tidak terlihat saat diketik; < 10 karakter ditolak |
| 2.4 | Selesai | Ringkasan → `y` → "Selesai" + baris `Panel web : https://...:8443` dan `SSH : ssh root@...` |
| 2.5 | Layar login | `/etc/issue` menampilkan IP fwos, alamat panel dan perintah SSH |
| 2.5b | ⚠️ SSH | `ssh root@<ip>` dengan password root berhasil dari jaringan "boleh akses"; dari IP lain timeout |
| 2.6 | Reboot | Wizard **tidak** muncul lagi |

Bila wizard tidak muncul: login root, jalankan `fwctl setup`, dan kirim `systemctl status fwos-setup`.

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
