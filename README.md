# Bentara OS (fwos)

**Bentara OS** (nama kode `fwos`) adalah OS firewall ringan untuk jaringan sendiri: Debian 13 + nftables, dikelola lewat web UI berbahasa Indonesia, CLI `fwctl`, dan satu file konfigurasi `config.yaml`. Nama brand tampil di panel, menu boot installer, login console/SSH dan nama file ISO (`bentara-os-*.iso`); hostname bawaan instalasi baru adalah `bentara`. Nama teknis (`fwctl`, `/etc/fwos`, service `fwos-*`, tarball update `fwos-*.tar.gz`) tetap `fwos` supaya update dari versi lama tetap berjalan. Seluruh logika ada di satu binary Go statis (±10 MB) tanpa dependensi runtime selain paket Debian standar.

Dirancang sebagai **firewall routed (tanpa NAT)** di antara VyOS (router core, pemegang IP publik) dan MikroTik (distribusi), berjalan sebagai VM di Proxmox. Pola yang sama berlaku untuk topologi lain: zona dan rule-nya bebas.

```
ISP ── VyOS (IP statis, NAT)
         │  vmbr1  (bridge internal Proxmox, tanpa NIC fisik)
       fwos   ens18 = zona "core"
         │  vmbr0 + VLAN tag  (NIC fisik satu-satunya)
       fwos   ens19 = zona "dist"
         │
     MikroTik ── klien
```

## Mulai cepat

1. Unduh ISO dari halaman **Releases** repo ini (cek dengan file `.sha256`):
   - `bentara-os-<versi>-offline-amd64.iso` (±850 MB): **tanpa internet**, untuk bare metal atau jaringan tertutup; sudah membawa firmware NIC/RAID;
   - `bentara-os-<versi>-installer-amd64.iso` (±70 MB): paket diunduh saat instalasi, jadi butuh internet.
2. Boot di VM Proxmox atau server (USB/IPMI) → *Install Bentara OS*.
3. Installer (bahasa Inggris) menanyakan langkah demi langkah: interface manajemen (bila lebih dari satu), IP manual atau DHCP, IP fwos, gateway, DNS, password root, jaringan yang boleh mengelola, password panel web, disk tujuan (bila lebih dari satu), lalu konfirmasi disk. Setelah reboot fwos langsung aktif, tanpa wizard.
4. Buka panel `https://<ip-fwos>:8443` atau `ssh root@<ip-fwos>`. Interface lain, zona, rule, VPN dan IDS diatur dari panel, seperti setup awal FortiGate.

Detail di [Instalasi](#instalasi). Daftar uji langkah demi langkah ada di **[docs/TESTING.md](docs/TESTING.md)**.

## Fitur

| Area | Yang bisa dilakukan |
|---|---|
| **Firewall** | Rule berbasis zona (`from`/`to`), objek alamat, protokol & port, accept/drop/reject, log per rule, hit counter, urutan naik/turun. IPv4 & IPv6. Kebijakan default drop. |
| **Jaringan** | Interface (VLAN, MTU, beberapa alamat), **bond LACP / active-backup dan bridge** (tanpa reboot), routing statis, hostname & DNS lewat form; deteksi NIC; ganti nama zona otomatis memperbarui semua referensi. |
| **Aman diubah** | Konfigurasi *kandidat* vs *berjalan* dengan diff; **commit-confirm** (rollback otomatis bila tidak dikonfirmasi, juga setelah reboot); akses manajemen tidak bisa terkunci oleh rule sendiri. |
| **Monitoring** | Dashboard, grafik trafik RX/TX per interface (1 jam / 24 jam), viewer log drop real-time dengan filter dan "teratas". |
| **NAT** | Port forward (DNAT, TCP/UDP, rentang port, batasi sumber, IPv4 & IPv6) dengan rule forward otomatis; source NAT masquerade atau ke alamat tetap. |
| **Multi-WAN** | Beberapa koneksi internet dengan pemantauan ping per gateway; **failover** otomatis (hitungan detik) atau **load balancing** berbobot per koneksi atau per perangkat, koneksi yang berjalan tidak dipindah saat route berubah; status, latensi, loss dan riwayat kejadian di panel; `fwctl wan`. |
| **QoS** | Shaping link internet dengan **CAKE** (upload dan download lewat IFB): tanpa bufferbloat, bandwidth adil per perangkat; **prioritas** voice/video/normal/bulk berdasarkan port/alamat (DSCP, juga untuk arah download lewat conntrack); **batas bandwidth** per perangkat atau per grup; statistik per prioritas (byte, drop, delay). |
| **Geo-IP** | Blokir negara tertentu atau **hanya izinkan** negara tertentu untuk koneksi masuk (opsional juga koneksi keluar); data negara diperbarui otomatis; cek negara sebuah IP; jaringan sendiri dan gateway tidak pernah terblokir. |
| **Captive portal** | Jaringan tamu dengan halaman login (klik setuju, password bersama, atau **voucher** sekali pakai yang bisa dicetak); HP/laptop membuka portal sendiri; walled garden; daftar perangkat dan tombol putus; sesi bertahan saat Terapkan. |
| **DHCP** | Server DHCP per interface (rentang, lama sewa, gateway/DNS/domain/NTP untuk klien), reservasi IP per MAC (juga dari daftar klien), DHCP relay; daftar klien aktif. |
| **DNS & filter** | Resolver cache untuk klien, record lokal, **filter domain** (termasuk subdomain) dari daftar internet (hosts/adblock) dan daftar manual dengan pengecualian; jawaban ke halaman blokir atau NXDOMAIN; **paksa DNS** (query ke DNS lain dibelokkan, DNS-over-TLS ditolak); statistik query. |
| **NTP** | Sinkronisasi jam (chrony) dengan status di panel; server waktu untuk klien per zona. |
| **Anti-DDoS** | Batas per IP sumber untuk SYN flood, koneksi bersamaan, UDP dan ICMP flood; batas khusus dan total per port; buang paket TCP tidak valid, bogon dan spoofing; pelanggar berulang otomatis di-ban; daftar penyerang teratas dan pemakaian tabel koneksi di panel. |
| **Blocklist** | Feed (Spamhaus DROP, FireHOL, dll.) diperbarui otomatis, blokir manual seketika (juga dari halaman Log), **auto-ban scanner** di kernel. Di-drop sebelum conntrack. **Halaman blokir** untuk klien yang membuka situs terblokir. |
| **VPN** | WireGuard untuk HP/laptop dan site-to-site; tambah peer dari web dengan **QR code**; zona `vpn` sendiri; peer baru tanpa memutus tunnel lain. |
| **OpenVPN** | VPN akses jarak jauh (UDP atau TCP) dengan PKI bawaan: profil `.ovpn` per klien diunduh dari panel, klien yang dicabut ditolak lewat CRL, route/DNS/full-tunnel di-push; status klien online. |
| **IPsec** | Tunnel site-to-site **route-based** (strongSwan, IKEv2/IKEv1, PSK): tiap tunnel menjadi interface `ipsecN` dalam zona, sehingga rule/NAT/QoS berlaku biasa; MSS clamping; status dan tombol sambung/putus. |
| **SSL inspection** | Proxy HTTPS transparan per zona: sertifikat dari CA Bentara (unduh dan pasang di klien), sertifikat situs asli tetap diverifikasi, **blokir per URL/path**, filter DNS dan blocklist dengan halaman blokir HTTPS, daftar **bypass** tanpa dekripsi (bank, kesehatan, aplikasi pinning), tolak QUIC, log URL. |
| **IDS / IPS** | Suricata 7 + ET Open; mode pasif (alert) atau inline NFQUEUE **fail-open**; update rule otomatis & reload live; matikan signature / blokir sumber dari tabel alert. |
| **High availability** | Pasangan dua firewall: **VRRP** (keepalived) memindahkan alamat virtual ke node sehat (failover < 1 detik dalam uji), **conntrackd** menyinkronkan tabel koneksi, dan **sinkronisasi konfigurasi** terenkripsi dari primary ke secondary (termasuk kunci WireGuard); status dan notifikasi failover. |
| **Instalasi** | ISO online (±70 MB) dan **offline** (±850 MB, tanpa internet, dengan firmware untuk bare metal); installer memilih NIC & disk, menanyakan IP manajemen, akses dan password langkah demi langkah; boot pertama langsung aktif. |
| **Notifikasi & log** | Kejadian penting (gateway putus/pulih, alert IDS tinggi, serangan DDoS & ban, login gagal/lockout, Terapkan/rollback, update, CPU/memori/disk/conntrack, interface down, feed gagal) dikirim lewat **email, webhook, Telegram** dengan tingkat minimum dan jeda; riwayat kejadian; **syslog remote/SIEM** (UDP/TCP/TLS, RFC 5424/3164, filter). |
| **Laporan** | Laporan 24 jam / 7 hari / 30 hari: trafik per interface, paket di-drop, Anti-DDoS, blocklist, Geo-IP, alert IDS, sumber & port paling banyak di-drop, DNS, kejadian; cetak/PDF; laporan harian lewat notifikasi. |
| **Backup & riwayat** | Setiap Terapkan menyimpan versi konfigurasi (100 terakhir, dengan status dan pelaku): bandingkan dengan yang berjalan, unduh, pulihkan. Backup penuh `/etc/fwos` (config, kunci, sertifikat, password, rahasia) dengan enkripsi password (AES-256-GCM); pulihkan dari panel atau `fwctl restore`. |
| **API** | REST `/api/v1` (JSON) dengan **token API** per aplikasi (role, batas IP, masa berlaku): status, konfigurasi, diff, apply/confirm/rollback, rules, objek, blocklist, riwayat, kejadian, WAN, HA; spesifikasi OpenAPI di `/api/v1/openapi.json`. |
| **Update** | `fwctl update`: pasang rilis GitHub terbaru di tempat (checksum diverifikasi), tanpa install ulang dan tanpa menyentuh config. |
| **Keamanan panel** | HTTPS (sertifikat self-signed otomatis), **beberapa akun dengan role** (admin, operator, viewer), **login LDAP/Active Directory** dengan role dari grup, **2FA TOTP** dengan QR dan kode pemulihan (bisa diwajibkan), password PBKDF2, CSRF, lockout login per IP dan per akun, CSP ketat, secret di luar `config.yaml`. |

## Konsep dasar

- **Zona.** Setiap interface masuk satu zona (`core`, `dist`, `vpn`, ...). Rule ditulis antar zona: `from: dist` → `to: core`. Chain `forward` untuk trafik yang *melewati* firewall, `input` untuk trafik *ke* firewall sendiri.
- **Evaluasi rule** dari atas ke bawah; rule pertama yang cocok menang. Yang tidak cocok di-drop (dan di-log, dibatasi 10/detik). Koneksi *established/related* otomatis lolos.
- **Satu sumber kebenaran.** Semua ada di `/etc/fwos/config.yaml`. Web UI hanya mengedit file itu; `fwctl apply` merender nftables, systemd-networkd, sysctl, WireGuard dan Suricata darinya.
- **Kandidat → terapkan → konfirmasi.** Perubahan disimpan dulu sebagai kandidat, ditinjau lewat diff, lalu diterapkan. Bila tidak dikonfirmasi dalam waktu yang dipilih (default 2 menit), semuanya kembali ke konfigurasi terakhir yang dikonfirmasi.
- **Data runtime terpisah dari konfigurasi.** Isi feed blocklist, blokir manual, auto-ban, kunci WireGuard dan rule Suricata dikelola sendiri (di `/etc/fwos/...`) dan bertahan melewati apply/rollback.

## Struktur repo

| Path | Isi |
|---|---|
| `cmd/fwctl` | CLI & server web (satu binary) |
| `internal/config` | Model & validasi `config.yaml` |
| `internal/render` | Generator nftables, networkd, sysctl, Suricata |
| `internal/apply` | Pemasangan file, aktivasi, commit-confirm & rollback |
| `internal/web` | Web UI (template & aset di-embed) |
| `internal/blocklist`, `wireguard`, `ids`, `setup`, `netinfo` | Fitur masing-masing |
| `deploy/` | Unit systemd & `install.sh` untuk Debian yang sudah terpasang |
| `image/iso/` | Builder ISO installer (preseed, menu boot, skrip pasca-instalasi) |
| `examples/config.yaml` | Contoh konfigurasi lengkap dengan komentar |

## Cara kerja

| Komponen | Fungsi |
|---|---|
| `/etc/fwos/config.yaml` | Konfigurasi **kandidat**: diedit lewat web UI atau teks |
| `/etc/fwos/running.yaml` | Konfigurasi yang sedang **aktif** |
| `fwctl apply` | Validasi → `nft -c` → pasang nftables + systemd-networkd + sysctl |
| commit-confirm | Setelah apply ada timer rollback (default 120 detik). Tanpa `fwctl confirm`, sistem kembali ke konfigurasi terakhir yang dikonfirmasi |
| reboot saat pending | `fwctl boot-check` mengembalikan konfigurasi terakhir yang dikonfirmasi sebelum firewall dimuat |

Kebijakan default:
- **input** (ke firewall sendiri): drop. Hanya `management.allow` yang boleh SSH/web UI. Rule ini selalu ditaruh paling atas sehingga rule buatan pengguna tidak bisa mengunci admin.
- **forward**: drop, kecuali yang diizinkan rule. Koneksi *established/related* otomatis lolos.
- Paket yang di-drop default di-log (dibatasi 10/detik): `journalctl -k | grep fwos`.

## Setup Proxmox (1 NIC)

1. Buat bridge internal untuk link VyOS ↔ fwos di **Datacenter → node → Network → Create → Linux Bridge**:
   `vmbr1`, tanpa *bridge port*, tanpa IP.
2. VM VyOS: tambahkan NIC di `vmbr1` (sisi LAN VyOS, mis. `10.255.0.1/30`).
3. VM fwos (dari ISO fwos, 2 vCPU, RAM 1 GB atau 2 GB bila IDS dipakai, disk 8 GB):
   - `net0` → `vmbr1`, model VirtIO, **Firewall tidak dicentang** → `ens18` (core)
   - `net1` → `vmbr0`, model VirtIO, **VLAN Tag** = VLAN ke MikroTik → `ens19` (dist)
4. Pastikan `vmbr0` *VLAN aware* dan port switch/MikroTik mengirim VLAN tersebut secara tagged.
5. Di VyOS, arahkan route ke jaringan klien lewat fwos (`10.255.0.2`), bukan langsung ke MikroTik.
   Di MikroTik, default route ke fwos (`10.255.1.1`).

> Nama `ens18`/`ens19` bisa berbeda. Cek dengan `ip link` di VM.

## Instalasi

### Dari ISO installer (disarankan)

Ada dua ISO dengan alur instalasi yang sama:

| ISO | Ukuran | Internet saat instalasi | Isi |
|---|---|---|---|
| `bentara-os-<versi>-offline-amd64.iso` | ±850 MB | **tidak perlu** | Debian 13 netinst + semua paket fwos (Suricata, WireGuard, …) + firmware NIC/RAID. Cocok untuk bare metal. |
| `bentara-os-<versi>-installer-amd64.iso` | ±70 MB | perlu (`deb.debian.org`) | Debian 13 netboot; paket diunduh saat instalasi. |

Setelah terpasang, keduanya identik. Internet tetap dibutuhkan nanti untuk `apt upgrade`, blocklist dan rule IDS, tetapi firewall berjalan normal tanpanya.

1. Siapkan mesin:
   - **VM Proxmox:** BIOS SeaBIOS atau OVMF/UEFI, disk ≥ 8 GB, RAM ≥ 1 GB (≥ 2 GB bila IDS dipakai), NIC VirtIO.
   - **Bare metal:** tulis ISO ke USB (`dd if=bentara-os-…-offline-amd64.iso of=/dev/sdX bs=4M`, Rufus mode DD, atau virtual media IPMI/iDRAC/iLO). Boot dari USB (BIOS atau UEFI, matikan Secure Boot bila gagal boot).
   - Hubungkan kabel ke port yang akan menjadi **port manajemen**. Untuk ISO online, dari IP itu mesin juga harus bisa ke internet.
2. Boot ISO. Menu boot (BIOS dan UEFI sama):

   | Entri | Untuk |
   |---|---|
   | **Install Bentara OS** (otomatis setelah 10 detik) | port manajemen biasa |
   | **Network Configuration** | port manajemen lewat VLAN, bridge, atau LACP bond: buat dulu di menu ini, lalu *Finish and continue the installation* |
   | Install Bentara OS (expert mode) | semua pertanyaan Debian ditampilkan |
   | Rescue mode | memperbaiki sistem terpasang |

   *Network Configuration* membuat VLAN (induk NIC, bond, atau bridge; ID 1–4094), bridge (anggota NIC atau bond), dan LACP bond 802.3ad (anggota NIC) langsung saat itu juga, lalu kembali ke menunya; *Remove a configuration* menghapus satu item. Semuanya tercatat di config sistem terpasang (panel → **Jaringan → Bond & bridge**, interface `mgmt` di atasnya). Switch yang belum diset LACP tetap tersambung lewat satu link. NIC virtual (VirtIO di Proxmox/QEMU) tidak melaporkan kecepatan link sehingga LACP tidak pernah aktif: installer memberi tahu dan membuat bond itu sebagai active-backup. Driver bridge tidak ada di installer Debian; ISO membawanya dari paket kernel Debian yang sama. Bila tetap gagal dimuat, selama instalasi IP dipasang di anggota pertama bridge dan bridge-nya dibuat saat boot pertama.

   Lalu semua pertanyaan dijawab langsung di installer, langkah demi langkah:

   | # | Layar installer | Contoh isian |
   |---|---|---|
   | 1 | Management interface (hanya bila >1 pilihan; *Go Back* membuka Network Configuration) | `eno1`, `bond0`, `bond0.20`; NIC lain diatur setelah instalasi |
   | 1b | How is the IP address set? *Manual* / *DHCP* | *Manual*; *DHCP* melewati langkah 2–4 dan memakai IP dari DHCP sebagai IP tetap (reservasikan di server DHCP) |
   | 2 | IP address | `192.168.1.50/24` (IP tetap fwos) |
   | 3 | Gateway | `192.168.1.1` |
   | 4 | Name server (DNS) | `192.168.1.1` |
   | 5 | Password root ×2 | untuk console dan SSH |
   | 6 | Jaringan yang boleh mengakses SSH & panel web | `192.168.1.0/24` (bawaan: subnet IP tadi) |
   | 7 | Password admin panel web ×2 | min. 10 karakter |
   | 8 | Disk tujuan (hanya bila ada >1 disk) | pilih disk sistem, **bukan** USB installer |
   | 9 | Konfirmasi disk yang dihapus | periksa disknya, lalu *Yes* |
   | 10 | Lokasi boot loader (BIOS saja) | disk yang sama dengan langkah 8, mis. `/dev/sda` |

   Setelah itu paket dipasang tanpa pertanyaan lagi.
3. Mesin reboot dan fwos langsung aktif, tanpa wizard. Layar login console menampilkan:
   ```
   Panel web : https://192.168.1.50:8443
   SSH       : ssh root@192.168.1.50
   ```
4. Lanjutkan di panel web → **Jaringan**: tambah NIC lain sebagai interface upstream/downstream (mis. `ens19` + VLAN ke MikroTik, atau `eno2`, `enp3s0f0` di server) dan route, lalu **Rule**, **VPN**, **IDS**. Atau lewat CLI: `ssh root@<ip>`, edit `/etc/fwos/config.yaml`, `fwctl apply`.

Hasil instalasi: satu interface `mgmt` (zona `mgmt`) dengan IP dari installer, blocklist Spamhaus + auto-ban aktif, VPN dan IDS nonaktif. SSH root dengan password diizinkan, tetapi hanya dari jaringan yang boleh mengakses.

Cadangan: bila langkah 6–7 dilewati (tombol *Go Back*), setelah reboot muncul **wizard console** yang menanyakan hal yang sama (IP manajemen, akses, password admin). Wizard juga bisa dijalankan manual selama belum ada konfigurasi aktif: login root lalu `fwctl setup`.

Membangun ISO sendiri (butuh Docker; memakai container `debian:trixie`):

```sh
make iso                              # online:  dist/bentara-os-<versi>-installer-amd64.iso + .sha256
make iso MINI=mini.iso                #          pakai mini.iso yang sudah diunduh
make iso-offline                      # offline: dist/bentara-os-<versi>-offline-amd64.iso + .sha256
make iso-offline NETINST=netinst.iso  #          pakai netinst yang sudah diunduh
```

ISO dasar Debian selalu dicek terhadap `SHA256SUMS` resmi sebelum di-remaster. Untuk ISO offline, `image/iso/fetch-debs.sh` mengunduh paket dari `image/iso/packages.txt` beserta seluruh dependensinya (versi rilis titik Debian 13, sama dengan base netinst) menjadi repo di `/fwos-repo` pada disc.

### Manual di Debian 13 yang sudah terpasang

Build di mesin mana pun yang punya Go:

```sh
make dist          # menghasilkan fwos-0.7.0.tar.gz
scp fwos-0.7.0.tar.gz root@<vm>:
```

Di VM (lebih aman dari **console Proxmox**, bukan SSH):

```sh
tar xzf fwos-0.7.0.tar.gz && sh deploy/install.sh
nano /etc/fwos/config.yaml
fwctl validate
fwctl passwd
fwctl apply -confirm 0
systemctl disable networking && mv /etc/network/interfaces /etc/network/interfaces.old
reboot
```

Web UI: `https://<ip-fwos>:8443` (sertifikat self-signed dibuat otomatis). Membuka `http://` ke port yang sama otomatis dialihkan ke `https://`, termasuk lewat port NAT.

Setiap menu bisa mengubah konfigurasi: Jaringan (interface, route, hostname/DNS, akses manajemen), Rules, Objek, Blocklist (feed, zona, auto-ban), VPN (server & peer) dan IDS (mode, zona, rule drop). Setelah menyimpan, tombol hijau **Terapkan** muncul di atas halaman itu juga; lalu klik **Konfirmasi** selama panel masih bisa diakses. **Sistem → config.yaml** menampilkan seluruh `/etc/fwos/config.yaml` sebagai teks untuk diedit manual, sama seperti dari CLI.

## Jaringan (interface & route)

Menu **Jaringan** mengatur interface (device, VLAN, zona, alamat, MTU), routing statis, hostname dan DNS tanpa menyentuh YAML. NIC yang terdeteksi tapi belum dipakai ditampilkan untuk dipilih.

- Interface yang sedang Anda pakai untuk membuka panel ditandai *Anda terhubung lewat sini*, dan mengedit atau menghapusnya memunculkan peringatan.
- Mengganti zona interface yang satu-satunya di zona itu ke nama baru dianggap **ganti nama zona**: rule, `blocklist.zones` dan `wireguard.listen_zones` ikut diperbarui.
- Menghapus interface yang zonanya masih dipakai rule ditolak, dengan daftar rule yang memakainya.
- Route ditolak jika gateway-nya tidak berada di subnet interface mana pun atau tujuannya duplikat. Kolom *Keluar lewat* menunjukkan interface yang dipakai.

Akses manajemen (`management.allow`, SSH, port web) sengaja tetap lewat editor YAML di menu Konfigurasi.

## Monitoring

- **Trafik**: grafik throughput RX/TX per interface (bit/s). Rentang 1 jam (sampel tiap 5 detik) dan 24 jam (rata-rata per menit). Riwayat 24 jam disimpan di `/etc/fwos/traffic.json` sehingga tetap ada setelah restart. Arahkan kursor ke grafik untuk melihat nilai; tombol *Tabel* menampilkan angka mentahnya.
- **Log**: paket yang di-drop oleh kebijakan default dan rule dengan `log: true`, dibaca dari log kernel (journald) dan diperbarui tiap 3 detik. Bisa difilter per IP, port, interface, rule, aksi, dan chain. Ada ringkasan sumber, port tujuan, dan rule teratas; klik salah satunya untuk memfilter.

Agar log tetap ada setelah reboot, pastikan journald persisten: `mkdir -p /var/log/journal && systemctl restart systemd-journald`.

## Blocklist

Tiga sumber, semuanya di-drop di hook `prerouting` (prioritas raw, sebelum conntrack), sehingga tetap ringan walau feed berisi ribuan prefix:

| Jenis | Asal | Berlaku | Cakupan |
|---|---|---|---|
| **Feed** | URL di `blocklist.feeds` (Spamhaus DROP, FireHOL, dll.) | otomatis tiap `update_hours`, atau tombol *Perbarui sekarang* | masuk dari `blocklist.zones`; keluar juga jika `outbound: true` |
| **Manual** | IP, CIDR atau **domain**: halaman Blocklist, tombol *Blokir* di halaman Log, atau `fwctl blocklist add` | seketika, tanpa Terapkan | dua arah, semua zona, bisa juga untuk mengisolasi klien internal |
| **Auto-ban** | sumber yang membuka lebih dari `auto.threshold` koneksi terblokir per menit | otomatis di kernel selama `auto.ban_minutes` | masuk dari `blocklist.zones` |

Pengaman:
- Subnet firewall, route internal, `management.allow` dan `blocklist.allow` **tidak pernah** diblokir oleh feed atau auto-ban, termasuk ketika feed memuat `10.0.0.0/8` (FireHOL level1 memuat bogon).
- Blokir manual menolak alamat manajemen, IP firewall sendiri, gateway (VyOS/MikroTik) dan DNS.
- Auto-ban hanya menghitung trafik yang memang akan di-drop, jadi layanan yang diizinkan tidak memicu ban.
- Isi feed baru ditulis ke disk setelah kernel menerimanya, sehingga file rusak tidak bisa membuat firewall gagal dimuat saat boot. Jika satu feed gagal diunduh, salinan terakhir yang berhasil tetap dipakai. Feed kosong atau halaman error ditolak.
- **Domain** di-resolve (A dan AAAA) lewat DNS firewall (`system.dns`), lalu IP-nya diblokir. Resolusi diulang tiap 5 menit, karena IP sebuah domain bisa berubah. Kalau DNS gagal, IP terakhir tetap diblokir. Keterbatasan yang perlu diketahui:
  - Subdomain tidak ikut terblokir; tambahkan sendiri (`www.situs.com`, `m.situs.com`).
  - Situs lain yang berbagi IP yang sama (CDN seperti Cloudflare, shared hosting) ikut terblokir.
  - Klien yang memakai DNS lain bisa mendapat IP berbeda.
- Apply dan rollback mempertahankan auto-ban yang sedang aktif serta sisa waktu blokir manual.

```
fwctl blocklist status
fwctl blocklist update
fwctl blocklist add 203.0.113.9 -for 24h -comment "scanner"
fwctl blocklist add situs-judi.example -comment "kebijakan kantor"
fwctl blocklist del 203.0.113.9/32
fwctl blocklist del situs-judi.example
fwctl blocklist unban 198.51.100.50
```

### Halaman blokir

Dengan `blocklist.block_page: true` (Blocklist → Pengaturan), klien internal yang membuka web yang IP atau domainnya ada di blokir manual (dan di feed, bila `outbound: true`):
- **HTTP** dialihkan ke halaman "Situs ini diblokir" dari firewall (port 8081, hanya bisa dicapai lewat pengalihan ini), berisi alamat, alasan (mis. domain dan keterangannya) dan waktu.
- **HTTPS** langsung diputus dengan TCP reset sehingga browser gagal seketika, tidak menunggu timeout. Menampilkan halaman untuk HTTPS butuh SSL inspection (sertifikat firewall dipasang di setiap klien); tanpa itu browser hanya akan menampilkan peringatan sertifikat.

## NAT

Menu **Firewall → NAT** atau `nat:` di `config.yaml`. Topologi bawaan (di belakang VyOS) tidak butuh NAT; NAT dipakai bila Bentara OS berdiri langsung di tepi internet.

- **Port forward**: `in` (zona asal), `proto` (tcp/udp/tcp_udp), `port` (port luar atau rentang), `to` (server internal), `to_port` (kosong = sama), opsional `dst` (alamat luar tertentu) dan `src` (sumber yang boleh). Rule forward untuk trafik itu dibuat otomatis dan diletakkan sebelum rule Anda; server melihat IP klien asli.
- **Source NAT**: `out` (zona keluar), `src` (kosong = semua IPv4), `to` (kosong = masquerade dengan alamat interface keluar, cocok untuk IP dinamis/multi-WAN).
- Belum didukung: hairpin NAT (akses dari LAN ke IP publik firewall sendiri).

## Multi-WAN

Menu **Jaringan → Multi-WAN** atau `wan:` di `config.yaml`. Setiap gateway (`interface`, `via`) dipantau dengan ping ke alamat `monitor` miliknya lewat link itu sendiri (route host otomatis), tiap `interval` detik; gateway dianggap down setelah `down_after` probe gagal berturut-turut dan up lagi setelah 2 probe berhasil.

| Mode | Route default |
|---|---|
| `failover` | gateway sehat dengan `priority` terkecil |
| `balance` | semua gateway sehat, dibagi sesuai `weight` |

Pembagian beban mode `balance` diatur `sticky`:

| `sticky` | Pembagian |
|---|---|
| `connection` (default) | tiap koneksi baru (alamat dan port) dibagi lewat multipath kernel; paling rata |
| `host` | hash alamat sumber: semua koneksi satu perangkat internal lewat gateway yang sama selama gateway itu up. Pakai bila ada situs (bank, game, login) yang menolak sesi dari dua IP publik |

```yaml
wan:
  mode: balance
  sticky: host
  gateways:
    - { name: isp1, interface: wan1, via: 45.0.0.1, monitor: 1.1.1.1, weight: 3 }    # 75%
    - { name: isp2, interface: wan2, via: 100.64.0.1, monitor: 8.8.8.8, weight: 1 }  # 25%
```

`weight` adalah rasio antar gateway: bobot 1 dan 2 = 1:2 (33%/67%), 2 dan 3 = 2:3 (40%/60%); panel menampilkan persentasenya. Yang dibagi adalah koneksi, bukan bandwidth, jadi pembagian bandwidth nyata hanya mendekati rasio.

Gateway dengan `backup: true` tidak ikut dibagi di mode `balance`; ia baru dipakai bila semua gateway non-cadangan down (beberapa cadangan dibagi sesuai bobotnya), lalu ditinggalkan lagi begitu salah satu gateway utama up:

```yaml
wan:
  mode: balance
  gateways:
    - { name: isp1, interface: wan1, via: 45.0.0.1, monitor: 1.1.1.1, weight: 2 }
    - { name: isp2, interface: wan2, via: 100.64.0.1, monitor: 8.8.8.8, weight: 3 }
    - { name: lte, interface: wan3, via: 192.168.8.1, monitor: 9.9.9.9, backup: true }
```

Di mode `failover` urutannya ditentukan `priority` (kecil dipakai dulu); `backup` tidak berpengaruh.

Satu link saja juga bisa dipantau: halaman Multi-WAN menampilkan route default statis yang belum dipantau dengan tombol **Pantau**, yang menjadikannya gateway `utama` (monitor 1.1.1.1) agar putusnya terdeteksi dan dinotifikasi.

Di kedua mode, koneksi dicatat ke gateway yang dipakai paket pertamanya (ct mark) dan tetap di sana sampai selesai, walau route default berubah: misalnya koneksi yang dibuka lewat ISP cadangan saat ISP utama down tidak diputus ketika ISP utama kembali. Koneksi lewat gateway yang down tetap berakhir (alamat NAT-nya milik link itu); perangkat yang hash-nya jatuh ke gateway down sementara memakai gateway lain. Kolom **Koneksi** di panel menghitung koneksi per gateway sejak aturan terakhir diterapkan.

Monitor berjalan di dalam `fwos-web`. Route cadangan per gateway (metric 100+prioritas) dipasang networkd, jadi bila monitor berhenti internet tetap jalan lewat urutan prioritas. Gateway pertama yang ditambahkan dari panel otomatis mengambil alih route default statis yang ada. Status di panel atau `fwctl wan`. Untuk internet keluar lewat beberapa link biasanya juga perlu source NAT masquerade ke zona link-link itu.

### Routing dinamis (OSPF, BGP)

Menu **Jaringan → Routing dinamis** atau `routing:` di `config.yaml`, dijalankan oleh FRR (`frr.service`, dinyalakan otomatis bila dipakai):

```yaml
routing:
  router_id: 10.255.0.2          # default: alamat IPv4 interface pertama
  ospf:
    enabled: true
    interfaces:
      - { interface: upstream, area: 0 }
      - { interface: downstream, passive: true, cost: 20 }   # diumumkan, tanpa neighbor
    redistribute: [static]
    default_originate: true
  bgp:
    asn: 65001
    networks: [203.0.113.0/24]    # hanya ini yang diumumkan (tidak pernah transit)
    neighbors:
      - { address: 198.51.100.1, remote_as: 64500, description: ISP utama }
```

OSPF mensyaratkan MTU yang sama di kedua sisi link; bila berbeda, tetangga tertahan di *ExStart* (panel menampilkan peringatan dan MTU tiap interface). Samakan MTU interface (Jaringan → Edit interface → MTU), atau set `mtu_ignore: true` pada interface OSPF itu (*Abaikan MTU* di panel).

Password TCP-MD5 per neighbor disimpan di `/etc/fwos/bgp-secret.json` (panel), bukan di `config.yaml`. Prefix yang diterima dibatasi `max_prefixes` (default 100000). Firewall membuka OSPF hanya di interface OSPF yang tidak passive dan TCP 179 hanya dari alamat neighbor. Selama routing aktif, networkd diset `ManageForeignRoutes=no` agar tidak menghapus route FRR. Status neighbor OSPF dan sesi BGP tampil di panel (`vtysh` di console).

### Policy-based routing

`wan.policies` (Jaringan → Multi-WAN → Kebijakan routing) mengirim koneksi tertentu lewat gateway tertentu, misalnya zona tamu lewat ISP2 atau VoIP (udp 5060) lewat ISP1. Kriteria: `from` (zona) dan/atau `src`, opsional `dst`, `proto`, `ports`; kebijakan pertama yang cocok yang dipakai. Bila gateway-nya down, trafik ikut route default (gateway lain); `strict: true` membuatnya tetap di gateway itu (putus daripada lewat jalur lain). Trafik antar jaringan internal tidak terpengaruh. Selain itu, koneksi yang **masuk** lewat sebuah gateway (port forward, akses panel lewat ISP cadangan) selalu dibalas lewat gateway yang sama.

Cara kerjanya: mark koneksi di nftables (bit `0xff00`), `ip rule fwmark` ke tabel per gateway (200+n, dan 264+n untuk strict), dengan aturan `lookup main suppress_prefixlength 0` di depan agar route internal tetap dipakai; monitor Multi-WAN mencabut route tabel gateway yang down.

## High availability

Menu **Jaringan → High availability** atau `ha:` di `config.yaml`, di kedua node:

```yaml
ha:
  enabled: true
  role: primary            # node lain: secondary
  sync_interface: sync     # link khusus antar node
  peer: 10.255.9.2         # alamat node lain di link itu
  vrid: 51
  virtual:                 # gateway yang dipakai klien, sama di kedua node
    - { interface: downstream, address: 10.255.1.3/30 }
  config_sync: true
  state_sync: true
```

- **VRRP** (keepalived, `fwos-ha.service`): primary berprioritas 150, secondary 100; alamat virtual pindah dalam hitungan detik bila node/link mati, dan kembali ke primary saat pulih (kecuali `no_preempt`). Transisi tercatat dan dikirim sebagai notifikasi (`ha`).
- **Sinkronisasi koneksi** (conntrackd FTFW, `fwos-conntrackd.service`, UDP 3780 di link sinkronisasi): koneksi yang berjalan tetap hidup setelah failover.
- **Sinkronisasi konfigurasi**: setelah Konfirmasi di primary, konfigurasi (dan kunci WireGuard) dikirim terenkripsi dengan rahasia bersama (`fwctl ha secret` atau panel) ke secondary, yang menerapkannya. Hostname, alamat interface, akses manajemen dan bagian `ha` tetap milik masing-masing node. Jam kedua node harus sinkron (NTP).
- Untuk NAT keluar pada pasangan HA, pakai source NAT ke alamat virtual WAN (bukan masquerade).
- `fwctl ha status|secret|sync`. Paket `keepalived` dan `conntrackd` ada di ISO; instalasi lama mendapatkannya lewat `fwctl packages`.

## QoS (traffic shaping)

Menu **Jaringan → QoS** atau `qos:` di `config.yaml`. Memakai fitur kernel (tc, CAKE, IFB, ctinfo), tanpa paket tambahan.

- `links`: interface internet dengan `upload_mbit` dan `download_mbit` (0 = download tidak di-shape). Isi ±90% kecepatan nyata agar antrean ada di firewall (bukan di modem), sehingga latensi tetap rendah saat link penuh. CAKE membagi bandwidth adil per perangkat (juga di balik NAT).
- `classes`: koneksi yang cocok (`proto`, `ports` tujuan, `src`, `dst`) masuk prioritas `voice`, `video`, `normal` atau `bulk`. Tandanya (DSCP) disimpan juga di conntrack dan dipulihkan untuk paket download sebelum shaper download.
- `limits`: batas `download_mbit`/`upload_mbit` untuk `addresses`, per perangkat (`per_host: true`) atau bersama; diterapkan dengan policer nftables (kelebihan di-drop, TCP menyesuaikan diri). Laju rata-rata mendekati batas; detik pertama boleh sedikit lebih.
- Script `tc` (`/etc/fwos/qos.sh`) dijalankan saat Terapkan bila berubah, dan saat boot oleh `fwos-qos.service`.

## Geo-IP

Menu **Firewall → Geo-IP** atau `geoip:` di `config.yaml`: `zones` (sisi internet), `mode` (`block` atau `allow`), `countries` (kode ISO, mis. `CN`, `RU`), `outbound` (mode block: klien juga tidak bisa menghubungi negara itu), `allow` (pengecualian), `update_hours` (default 168). Data rentang IP per negara diunduh dari sumber yang dipilih di panel (*Sumber data negara*): **ipverse** (data RIR di GitHub, default untuk config baru), **ipdeny.com**, atau URL sendiri (`geoip.source`/`source6`, `%s` = kode negara huruf kecil; 404 berarti negara tanpa IPv6). Data disimpan, jadi unduhan yang gagal memakai salinan terakhir; status per negara di panel menampilkan galatnya (mis. sumber tidak terjangkau).

Filter berlaku untuk **koneksi baru** setelah conntrack, sehingga balasan untuk koneksi yang dimulai klien LAN tidak terpengaruh, juga di mode `allow`. Jaringan sendiri, route internal, `management.allow` (kecuali `0.0.0.0/0`), gateway di zona itu dan `geoip.allow` tidak pernah diblokir. Pemetaan IP ke negara tidak sempurna (VPN, proxy, CDN). Di mode `allow`, koneksi masuk juga ditolak selama data negara belum terunduh.

## Captive portal

Menu **Layanan → Captive portal** atau `captive:` di `config.yaml` (`zones`, `mode` click/password/voucher, `minutes`, `title`, `message`, `allow`, `redirect`). Di zona tamu, perangkat yang belum masuk: HTTP diarahkan ke portal (port 8082, jawaban 511 agar deteksi captive portal HP/laptop terpicu), HTTPS ditolak cepat, DNS tetap jalan, trafik lain di-drop kecuali alamat `allow` (walled garden). Setelah masuk, IP perangkat masuk set nftables dengan timeout sesuai durasi (voucher memakai durasinya sendiri) dan trafiknya mengikuti rule zona biasa. Password tamu dan voucher disimpan di `/etc/fwos/captive`; sesi disalin ke file elemen sehingga bertahan saat Terapkan. Aktifkan juga DHCP dan DNS di zona tamu.

## DHCP, DNS dan NTP

Menu **Layanan**. DHCP dan DNS dijalankan oleh dnsmasq (`fwos-dns.service`), NTP oleh chrony. Paket `dnsmasq-base` dan `chrony` sudah ada di ISO baru; instalasi lama mendapatkannya otomatis saat `fwos-web` versi baru pertama kali berjalan (butuh internet), atau dengan `fwctl packages`. Firewall membuka port 67/53/123 hanya untuk interface/zona yang dilayani.

- **DHCP** (`dhcp.servers`): rentang alamat, lama sewa, gateway dan DNS (default: alamat firewall di interface itu; DNS firewall bila resolver aktif di zona itu), domain lokal, NTP (bila NTP melayani zona itu), reservasi `static` per MAC. Daftar klien aktif di panel dengan tombol *Jadikan reservasi*. `dhcp.relays` meneruskan permintaan ke server DHCP lain.
- **DNS** (`dns.zones`): resolver cache dengan upstream `dns.upstream` (default `system.dns`), record lokal (`records`), log query opsional (statistik 1 jam terakhir: query, diblokir, domain/klien teratas, query terbaru).
- **Filter DNS** (`dns.filter`): domain di `block` dan di daftar `lists` (format hosts, daftar polos atau adblock `||domain^`, diperbarui tiap `update_hours`) diblokir **beserta semua subdomain**, kecuali yang ada di `allow`. Dengan `block_page` jawabannya alamat firewall sehingga HTTP menampilkan halaman blokir (dengan nama daftar sebagai alasan); HTTPS dijawab dengan sertifikat untuk nama situs itu dari CA Bentara (CA yang sama dengan SSL inspection): perangkat yang sudah memasang CA itu langsung melihat halaman blokir, perangkat lain melihat peringatan sertifikat lalu halaman blokir setelah *Lanjutkan* (situs yang ada di daftar HSTS browser tidak bisa dilanjutkan, tetapi tetap terblokir). Tanpa `block_page` jawabannya NXDOMAIN. Semua jenis record domain yang diblokir dijawab firewall sendiri, termasuk record HTTPS/SVCB yang bisa membawa alamat asli situs. Dibanding blokir domain di Blocklist (berbasis IP), filter DNS tidak ikut memblokir situs lain di CDN yang sama.
- **Cek domain** (halaman DNS & filter): masukkan domain atau URL untuk melihat apakah filter yang sedang berjalan memblokirnya, lewat domain mana (domain itu sendiri atau induknya) dan dari daftar mana; domain yang belum diblokir bisa langsung diblokir dari situ.
- **Paksa DNS** (`dns.force`): query DNS klien ke server mana pun dibelokkan ke firewall dan DNS-over-TLS (port 853) ditolak. DNS-over-HTTPS di browser tidak bisa dibelokkan; matikan lewat kebijakan browser bila perlu.
- **NTP** (`ntp.zones`, `ntp.servers`): status sinkronisasi dan sumber waktu di panel.

## Anti-DDoS

Menu **Firewall → Anti-DDoS** atau bagian `ddos:` di `config.yaml`. Berlaku untuk trafik yang masuk dari `ddos.zones` (sisi internet), per IP sumber:

| Proteksi | Tempat | Nilai bawaan |
|---|---|---|
| Paket TCP tidak valid (null, xmas, SYN+FIN, SYN+RST) | prerouting, sebelum conntrack | aktif |
| Sumber bogon (0/8, 127/8, 169.254/16, multicast, TEST-NET, …; **bukan** IP privat) | sebelum conntrack | aktif |
| Anti-spoofing: sumber harus bisa dirouting kembali lewat interface yang sama | sebelum conntrack | aktif |
| SYN flood: koneksi TCP baru per detik | sebelum conntrack, jadi tabel koneksi tidak terisi | 100/detik |
| Batas per layanan: per IP dan total untuk port tertentu (mis. SSH 5/detik, HTTPS 200/detik dengan total 5.000/detik) | sebelum conntrack | — |
| Koneksi bersamaan | setelah conntrack | 1.000 |
| UDP flood: paket UDP tanpa balasan per detik | setelah conntrack (balasan dari internet tidak terhitung) | 1.000/detik |
| ICMP flood | setelah conntrack | 20/detik |
| Ban pelanggar berulang ke auto-ban (lama ban = `blocklist.auto.ban_minutes`) | — | setelah 600 paket ditahan per menit |

Pengaman: subnet firewall, route internal, `management.allow` (kecuali `0.0.0.0/0`) dan `ddos.allow` tidak pernah dibatasi. Subnet link internet sendiri **tidak** dikecualikan, hanya IP gateway-nya (VyOS), karena tetangga di subnet itu sama tidak tepercayanya dengan internet. Saat aktif, `tcp_synack_retries`, `tcp_max_syn_backlog` dan timeout SYN conntrack ikut disetel, dan `conntrack_max` bisa diperbesar.

Halaman Anti-DDoS (dan Dashboard) menampilkan paket yang ditahan **hari ini** (tidak ter-reset oleh Terapkan) dan sejak ruleset terakhir dimuat, per jenis, **penyerang teratas** 10 menit terakhir (dengan tombol blokir 24 jam) dan pemakaian tabel koneksi. Keterbatasan:
- Serangan yang lebih besar dari bandwidth link internet memenuhi link sebelum sampai ke firewall; itu harus ditangani di hulu (ISP, scrubbing center, CDN).
- Banyak pengguna di balik satu IP publik (NAT kantor/CGNAT) berbagi satu batas; naikkan batas atau tambahkan IP-nya ke `ddos.allow`.
- Matikan anti-spoofing bila routing asimetris (trafik masuk dan keluar lewat jalur berbeda).

## VPN WireGuard

Akses remote (HP, laptop) dan site-to-site. `wg0` menjadi zona tersendiri (default `vpn`), sehingga apa yang boleh diakses klien VPN diatur dengan rule biasa (`from: vpn`).

```yaml
wireguard:
  enabled: true
  listen_zones: [core]           # port UDP dibuka dari arah VyOS
  addresses: [10.99.0.1/24]      # subnet tunnel
  endpoint: 203.0.113.10:51820   # IP publik VyOS + port yang di-forward
  allow_management: true         # panel & SSH bisa diakses lewat VPN
```

**Di VyOS** (VyOS memegang IP publik), teruskan port dan beri route ke subnet tunnel. Ganti `eth0` dengan interface WAN:

```
configure
set nat destination rule 100 description 'WireGuard ke fwos'
set nat destination rule 100 inbound-interface name 'eth0'
set nat destination rule 100 protocol 'udp'
set nat destination rule 100 destination port '51820'
set nat destination rule 100 translation address '10.255.0.2'
set protocols static route 10.99.0.0/24 next-hop '10.255.0.2'
commit
save
```

Untuk peer *full tunnel*, aturan source NAT di VyOS juga harus mencakup `10.99.0.0/24`, dan fwos butuh rule `from: vpn` ke `to: core`.

**Menambah peer** di menu VPN: kunci dibuat otomatis, lalu config klien ditampilkan **sekali** sebagai QR code (untuk aplikasi WireGuard di HP) dan file `.conf`. Private key klien tidak disimpan di firewall. Bisa juga memakai public key milik sendiri. Peer aktif setelah diterapkan. Penambahan atau perubahan peer diterapkan dengan `wg syncconf`, sehingga peer lain tidak terputus. Tunnel hanya di-restart bila alamat, port atau jaringan site-to-site yang dihapus berubah.

Klien memakai DNS dari `wireguard.client_dns` (default `system.dns`). Pastikan ada rule yang mengizinkan zona `vpn` ke DNS tersebut. Contoh config sudah menyertakan rule `vpndns` dan `vpnlan`.

Kunci server dan preshared key disimpan di `/etc/fwos/wireguard/` (mode 0600), tidak di `config.yaml`, sehingga tidak muncul di editor YAML maupun diff. Status peer (online, handshake terakhir, trafik) bisa dilihat di menu VPN atau dengan `wg show`.

## OpenVPN

Menu **Jaringan → OpenVPN** atau `openvpn:` di `config.yaml` (`enabled`, `proto` udp/tcp, `port`, `network`, `zone`, `listen_zones`, `endpoint`, `routes`, `dns`, `full_tunnel`, `clients`). Bentara OS membuat CA sendiri (ECDSA P-256, `/etc/fwos/openvpn`), sertifikat server, kunci `tls-crypt`, dan sertifikat per klien saat Terapkan. Profil `.ovpn` (semua sertifikat di dalamnya) diunduh dari panel. Klien yang dinonaktifkan atau dihapus dicabut lewat CRL dan sesi yang berjalan diputus. Klien masuk ke interface `ovpn0` di zonanya; atur akses dengan rule, dan beri route ke `network` lewat firewall di router internal. Gunakan WireGuard bila perangkat mendukungnya (lebih cepat); OpenVPN untuk kompatibilitas, termasuk TCP 443 di jaringan yang ketat.

## IPsec site-to-site

Menu **Jaringan → IPsec** atau `ipsec.tunnels` di `config.yaml`:

```yaml
ipsec:
  tunnels:
    - name: cabang-bdg
      remote: 203.0.113.5            # peer (FortiGate, MikroTik, pfSense, VyOS, cloud VPN…)
      local_subnets: [10.10.0.0/16]
      remote_subnets: [192.168.50.0/24]
      zone: ipsec                    # zona interface ipsecN untuk rule
      # version: 1, proposals, esp_proposals, local_id, remote_id, passive
```

Pre-shared key diisi di panel (disimpan di `/etc/fwos/ipsec-psk.json`, 0600, bukan di `config.yaml`). Setiap tunnel menjadi interface XFRM `ipsec0`, `ipsec1`… dengan route ke subnet remote; akses diatur dengan rule zona (mis. `from: ipsec` → `to: dist`). Proposal bawaan: AES-GCM/ECP256 dengan cadangan AES-CBC-SHA256/MODP2048. Tunnel dicoba terus sampai peer siap, dan dibangun ulang otomatis saat ada trafik (trap). UDP 500/4500 dan ESP dibuka otomatis; bila firewall di belakang router lain, teruskan UDP 500 dan 4500 ke firewall (NAT-T). Paket `strongswan-swanctl` dan `charon-systemd` ada di ISO (instalasi lama: `fwctl packages`).

## SNMP

Menu **Layanan → SNMP** atau `snmp:` (`zones`, `allow`, `location`, `contact`, `v3_user`, `trap_host`). Agen net-snmp (`fwos-snmpd`) hanya-baca, menjawab di interface zona terpilih dan hanya untuk sumber di `allow` (wajib, tidak boleh `/0`). Community v2c dan password SNMPv3 (authPriv, SHA + AES) disimpan di `/etc/fwos/snmp-secret.json` (0600), tidak di `config.yaml`, dan langsung dimuat ulang saat diganti. `trap_host` menerima trap v2c: coldStart, linkDown/linkUp per interface, dan authenticationFailure. Data yang tersedia: IF-MIB (trafik/status interface), HOST-RESOURCES (CPU, memori, disk), UCD (load). Zabbix: template *Linux by SNMP*.

## Manajemen terpusat (Perangkat)

Menu **Sistem → Perangkat** (admin) memantau firewall Bentara OS lain lewat REST API-nya. Di tiap perangkat buat token API (Pengguna → Token API: `viewer` untuk memantau, `operator` untuk aksi; batasi ke alamat firewall pusat), lalu tambahkan dengan nama, alamat `https://host:8443` dan token. Sertifikat yang ditunjukkan saat pertama terhubung dipin (SHA-256); bila berubah, perangkat ditolak sampai dipin ulang. Setiap menit: online/offline, versi dan update tersedia, uptime, CPU/memori, interface, gateway WAN yang down, status HA, perubahan yang belum diterapkan/menunggu konfirmasi, dan kejadian terakhir; perangkat yang tidak bisa dihubungi atau kembali online dikirim lewat notifikasi. Aksi: blokir alamat di semua perangkat sekaligus, unduh `config.yaml` yang berjalan dari tiap perangkat, buka panelnya. Daftar dan token disimpan di `/etc/fwos/fleet.json` (0600, ikut backup terenkripsi).

## Update paket Debian

**Sistem → Update → Paket sistem** menampilkan paket Debian yang bisa di-update (update keamanan ditandai), dicek otomatis setiap hari dengan notifikasi bila ada update keamanan baru atau firewall perlu reboot. Tombol **Pasang update keamanan** (`unattended-upgrade`) atau **Pasang semua** berjalan di latar belakang; ada tombol **Reboot**. `system.auto_security_updates: true` memasang update keamanan otomatis setiap hari (`/etc/apt/apt.conf.d/52fwos-auto-upgrades`); firewall tidak pernah reboot sendiri.

## Kontrol aplikasi

Menu **Firewall → Kontrol aplikasi** atau `apps:`. Aturan memilih zona, aplikasi dari katalog (media sosial, pesan, video & musik, game, BitTorrent, DNS terenkripsi) atau aplikasi kustom (`apps.custom`: domain dan/atau CIDR), dan opsional jadwal (`days: [mon..sun]`, `from`/`to` HH:MM, boleh melewati tengah malam):

```yaml
apps:
  rules:
    - { name: jam-kerja, zones: [lan], apps: [tiktok, youtube, mobilelegends, doh], days: [mon, tue, wed, thu, fri], from: "08:00", to: "17:00" }
  custom:
    - { id: judi-x, name: Judi X, domains: [judi-x.example] }
```

Cara kerja: dnsmasq memasukkan alamat hasil resolve domain aplikasi ke set nftables (`nftset=`, timeout 6 jam), dan chain `apps` (sebelum chain forward utama, jadi koneksi yang sedang berjalan ikut diputus saat jadwal mulai) menolak trafik ke set itu, TCP dan UDP/QUIC. Rentang alamat tetap (mis. Telegram) diblokir langsung. BitTorrent dikenali Suricata dari protokolnya, jadi butuh IDS mode `ips` di zona itu. Zona harus memakai DNS firewall (`dns.zones`); aktifkan `dns.force` dan blokir juga aplikasi `doh` agar tidak mudah dilewati. Batasan: layanan di CDN bersama bisa ikut terblokir, dan perangkat yang masih menyimpan alamat lama di cache-nya baru terblokir setelah cache itu habis.

## SSL inspection

Menu **Firewall → SSL inspection** atau `tls_inspect:` di `config.yaml` (`zones`, `bypass`, `block_urls`, `block_quic`, `log_urls`). HTTPS (TCP 443) dari zona klien dibelokkan ke proxy di firewall (port 8083). Proxy membaca SNI; domain `bypass` dan koneksi tanpa SNI diteruskan apa adanya tanpa dekripsi. Selebihnya, proxy menampilkan sertifikat yang ditandatangani CA Bentara (`/etc/fwos/tlsinspect/ca.crt`, unduh dari panel, pasang di klien lewat GPO/MDM) dan menyambung ke **IP tujuan asli** sambil memverifikasi sertifikat asli situs, sehingga SNI palsu tidak bisa dipakai untuk menembus tujuan lain. Di dalam proxy berlaku `block_urls` (domain atau domain/awalan-path), filter DNS dan blokir manual, dengan halaman blokir yang tampil benar di HTTPS. `block_quic` menolak UDP 443 agar browser memakai TCP. Tamu captive portal baru diinspeksi setelah masuk.

Catatan: dekripsi membuka isi komunikasi pengguna; pastikan dasar hukum dan pemberitahuan (UU PDP), dan masukkan perbankan/kesehatan ke bypass. Aplikasi dengan certificate pinning harus di-bypass.

## IDS / IPS (Suricata)

Suricata 7 dengan rule ET Open, dikelola dari menu **IDS**.

| Mode | Cara kerja | Efek |
|---|---|---|
| `ids` | af-packet, pasif di interface zona `ids.zones` | hanya alert |
| `ips` | NFQUEUE inline untuk trafik forward yang masuk/keluar `ids.zones` | rule yang cocok dengan `ids.drop` memblokir, sisanya alert |

```yaml
ids:
  enabled: true
  mode: ips
  zones: [core]
  drop:
    - group:emerging-malware.rules
    - group:emerging-exploit.rules
```

**Kebutuhan:** Suricata 7.0.10 dengan ET Open (±54.000 rule aktif) terukur memakai ±650 MB RAM, memuncak ±900 MB saat rule dimuat ulang. Beri VM minimal 2 GB (nyaman 3 GB). Halaman IDS memberi peringatan bila RAM di bawah 2 GB, dan Terapkan menolak menyalakan IDS bila RAM di bawah 1,5 GB (sistem bisa kehabisan memori). Start awal butuh ±35 detik; selama itu trafik tetap lewat (fail-open).

Cara kerja dan pengaman:
- Mode IPS memakai antrean **fail-open** (`queue flags bypass` + `nfq.fail-open`): bila Suricata mati, sedang restart, atau kewalahan, trafik tetap lewat tanpa pemeriksaan, bukan internet putus.
- Chain IPS berjalan **setelah** filter firewall, jadi hanya trafik yang sudah diizinkan firewall yang diperiksa.
- Config bawaan `/etc/suricata/suricata.yaml` tidak diubah. fwos hanya menulis override kecil (`--include /etc/fwos/suricata.yaml`) dan `HOME_NET` lewat `--set`. `HOME_NET` otomatis berisi subnet interface, route internal dan VPN, atau isi `ids.home_net`.
- Rule diperbarui otomatis tiap `update_hours` (default 24 jam) dengan `suricata-update`, lalu dimuat ulang secara live (USR2) tanpa memutus trafik. Mengubah `ids.drop` atau mematikan signature cukup membangun ulang dari cache, tanpa mengunduh ulang.
- Di tabel alert: **Matikan** menonaktifkan signature (untuk false positive), **Blokir sumber** memasukkan IP ke blocklist manual selama 24 jam.

Saran: jalankan `mode: ids` beberapa hari, matikan signature yang false positive, baru pindah ke `ips`.

## Akun panel dan 2FA

Menu **Sistem → Pengguna** (admin) dan **Akun saya** (semua akun, lewat nama di kanan atas).

| Role | Boleh |
|---|---|
| `admin` | semua, termasuk pengguna, backup/restore, update dan rahasia notifikasi |
| `operator` | melihat semua dan mengubah/menerapkan konfigurasi, memblokir IP |
| `viewer` | hanya melihat |

- Instalasi lama: password di `admin.pass` otomatis menjadi akun `admin`.
- **2FA (TOTP)**: di Akun saya → *Atur 2FA*, pindai QR dengan aplikasi autentikator, masukkan kodenya; 8 kode pemulihan sekali pakai ditampilkan sekali. Login lalu meminta kode 6 angka (kode yang sama tidak bisa dipakai dua kali). `management.require_2fa: true` mewajibkan 2FA: akun tanpa 2FA hanya bisa membuka Akun saya sampai mengaturnya.
- Lockout: 5 percobaan gagal per IP atau per akun dalam 5 menit. Login, gagal login, perubahan akun dan 2FA tercatat sebagai kejadian (notifikasi).
- **LDAP / Active Directory** (Pengguna → LDAP, atau `management.ldap`): `url` (`ldaps://` atau `ldap://` + `starttls`), `base_dn`, `bind_dn` akun layanan (passwordnya disimpan di `/etc/fwos/ldap-bind`), `user_filter` (default `(|(sAMAccountName=%s)(uid=%s))`), `admin_group`/`operator_group`/`viewer_group` (nama atau DN). Grup dibaca dari `memberOf` (AD) atau dicari dari grup yang memuat pengguna (OpenLDAP). Akun lokal dicek lebih dulu, jadi tetap bisa masuk bila direktori mati; akun direktori tanpa grup panel ditolak. 2FA TOTP berlaku untuk akun lokal.
- **RADIUS** (Pengguna → RADIUS, atau `radius:`): `servers` (dicoba berurutan), `nas_id`, `panel: true` untuk login panel, `default_role`. Shared secret di `/etc/fwos/radius-secret`. Role dari atribut `Filter-Id` atau `Class` (`admin`, `operator`, `viewer`, boleh berawalan `fwos:`). Permintaan selalu membawa Message-Authenticator dan balasan wajib membawanya (perlindungan Blast-RADIUS, CVE-2024-3596); `legacy: true` hanya untuk server lama yang belum ditambal. Captive portal `mode: radius` memakai server yang sama untuk akun hotspot; `Session-Timeout` dari server membatasi durasi sesi, `Calling-Station-Id` berisi MAC tamu.
- Console: `fwctl passwd [-u nama]`, `fwctl user list|add <nama> <role>|del <nama>|role <nama> <role>|reset-2fa <nama>`.

## API untuk otomatisasi

Buat token di **Sistem → Pengguna → Token API** (atau `fwctl token add <nama> <role> [cidr…]`). Token hanya ditampilkan sekali; yang disimpan hanya hash-nya. Role `viewer` hanya membaca, `operator`/`admin` boleh mengubah. Token salah dikunci per IP seperti login.

```sh
T=bnt_...; FW=https://10.255.0.2:8443/api/v1
curl -sk -H "Authorization: Bearer $T" $FW/status
curl -sk -H "Authorization: Bearer $T" -X POST $FW/rules \
     -d '{"chain":"forward","from":"dist","to":"core","proto":"tcp","ports":["443"],"action":"accept","comment":"web"}'
curl -sk -H "Authorization: Bearer $T" $FW/diff
curl -sk -H "Authorization: Bearer $T" -X POST $FW/apply -d '{"confirm":120}'
curl -sk -H "Authorization: Bearer $T" -X POST $FW/confirm
curl -sk -H "Authorization: Bearer $T" -X POST $FW/blocklist -d '{"addr":"203.0.113.9","duration":"24h"}'
```

Ansible (modul `uri`):

```yaml
- uri:
    url: "https://{{ fw }}:8443/api/v1/objects/kantor"
    method: PUT
    headers: { Authorization: "Bearer {{ token }}" }
    body_format: json
    body: { addresses: [10.50.0.0/16], comment: cabang }
    validate_certs: false
```

Perubahan masuk ke konfigurasi kandidat seperti edit di panel (divalidasi dulu) dan tercatat di riwayat sebagai `api:<token>`. `PUT /config` mengganti seluruh kandidat (YAML atau JSON). Daftar lengkap: `/api/v1/openapi.json` (tanpa token).

## Backup dan riwayat konfigurasi

Menu **Sistem → Backup & riwayat**.

- **Riwayat**: setiap Terapkan (panel atau `fwctl apply`) menyimpan konfigurasinya di `/etc/fwos/history` dengan status *menunggu*, *dikonfirmasi*, *di-rollback* atau *diterapkan* dan siapa yang menerapkan. Bandingkan versi dengan konfigurasi berjalan, unduh, atau pulihkan sebagai kandidat lalu Terapkan. `fwctl history`, `fwctl history show <id>`, `fwctl history restore <id>`.
- **Backup penuh**: arsip `/etc/fwos` berisi konfigurasi, kunci WireGuard, sertifikat panel, password admin, rahasia notifikasi, blokir manual, statistik dan riwayat. Data yang bisa diunduh ulang (feed, data negara, daftar DNS, rule IDS) tidak ikut. Dengan password, arsip dienkripsi (PBKDF2-SHA256 + AES-256-GCM, file `.bbk`); tanpa password simpan file dengan hati-hati karena berisi kunci. `fwctl backup [-password] [-o file]`.
- **Pulihkan**: unggah backup (`.bbk`/`.tar.gz`) atau `config.yaml` di panel, atau `fwctl restore <file> [-with-password]`. Konfigurasi divalidasi dulu; konfigurasi yang berjalan saat backup dibuat menjadi kandidat (Terapkan untuk mengaktifkan), kunci dan rahasia langsung dipulihkan. Password admin hanya diganti bila diminta.

## Notifikasi, syslog dan laporan

Menu **Sistem → Notifikasi & log** (`notify:` dan `logging:` di `config.yaml`).

- **Saluran**: email SMTP (STARTTLS/TLS, mis. Gmail dengan app password), webhook (POST JSON berisi `host`, `time`, `kind`, `level`, `title`, `text`), Telegram (token dari @BotFather + chat ID). Password SMTP dan token bot disimpan di `/etc/fwos/notify-secrets.json`, tidak di `config.yaml`. Tombol *Kirim tes* menguji pengaturan yang sudah diterapkan.
- **Aturan**: `min_level` (info/warning/critical), `cooldown_minutes` (kejadian sama tidak dikirim ulang dalam jeda ini), `events` (jenis: `wan`, `ids`, `ddos`, `login`, `config`, `update`, `system`, `lists`; kosong = semua), `daily_report` dan `report_hour`.
- **Syslog remote** (`logging.remote`): journal diteruskan real-time ke server syslog/SIEM lewat `udp`/`tcp`/`tls`, format `rfc5424`/`rfc3164`, filter `security` (drop, ban, alert, login), `firewall` (ditambah layanan jaringan) atau `all`.
- **Laporan** (menu Status → Laporan): 24 jam, 7 hari atau 30 hari; total trafik dan counter dikumpulkan tiap 5 menit dan disimpan 31 hari. Tombol *Cetak / PDF*.

## Perintah

```
fwctl validate              cek config kandidat
fwctl render [-o dir]       tampilkan ruleset nftables / tulis semua file ke dir
fwctl apply [-confirm 120]  terapkan dengan auto-rollback (0 = tanpa rollback)
fwctl confirm               pertahankan apply terakhir
fwctl rollback              kembali ke konfigurasi terakhir yang dikonfirmasi
fwctl status                status pending
fwctl passwd                set password admin web UI
fwctl version               versi terpasang
fwctl update [-check]       perbarui ke rilis GitHub terbaru tanpa install ulang
```

## Update tanpa install ulang

`fwctl update` mengambil rilis terbaru dari GitHub, mencocokkan checksum `.sha256`, lalu mengganti `fwctl`, unit systemd dan README, kemudian me-restart panel web. Yang **tidak** disentuh: `/etc/fwos` (config, password, kunci WireGuard, sertifikat), ruleset yang sedang aktif, dan paket Debian.

Karena repo ini privat, buat dulu token read-only di GitHub: *Settings → Developer settings → Fine-grained tokens → Generate*, Repository access: hanya `Saypul/fwos`, Permissions: **Contents: Read-only**. Lalu di fwos:

```sh
fwctl update -set-token     # tempel token (tidak tampil), disimpan di /etc/fwos/github-token (0600)
fwctl update -check         # lihat versi terpasang vs tersedia
fwctl update                # pasang rilis terbaru
fwctl update -tag v0.11.0   # pasang versi tertentu (juga untuk turun versi)
```

**Dari panel web (sejak 0.13.0):** menu **Sistem → Update**. Simpan token di sana sekali; panel mengecek GitHub tiap 6 jam dan menampilkan **"Update tersedia"** di pojok kanan atas. Klik, lalu **Pasang**; panel dimulai ulang dan Anda login lagi.

Perubahan ruleset dari versi baru berlaku setelah konfigurasi diterapkan lagi. Setelah update, panel mendeteksi bila aturan yang terpasang masih buatan versi lama dan menampilkan banner **Terapkan ulang** (konfigurasi berjalan diterapkan lagi dengan konfirmasi seperti biasa); `fwctl status` menampilkan hal yang sama. Update paket Debian tetap lewat `apt update && apt upgrade`.

**Dari versi ≤ 0.10.1** (belum punya `fwctl update`), cukup sekali secara manual:

1. Di PC, unduh `fwos-<versi>.tar.gz` dari halaman Releases (login GitHub).
2. Salin dan pasang:
   ```sh
   scp fwos-<versi>.tar.gz root@<ip-fwos>:/tmp/
   ssh root@<ip-fwos>
   cd /tmp && tar xzf fwos-<versi>.tar.gz
   install -m 0755 bin/fwctl /usr/local/bin/fwctl
   install -m 0644 deploy/*.service /etc/systemd/system/
   systemctl daemon-reload && systemctl restart fwos-web
   fwctl version
   ```
3. Selanjutnya cukup `fwctl update`.

## Format rule

```yaml
rules:
  - id: cliout          # dibuat otomatis jika kosong
    chain: forward      # forward = melewati firewall, input = ke firewall
    from: dist          # zona masuk (kosong = semua)
    to: core            # zona keluar (forward saja)
    src: [clients]      # IP, CIDR, atau nama objek (kosong = any)
    dst: []
    proto: tcp          # any | tcp | udp | tcp_udp | icmp
    ports: ["443", "8000-8100"]
    action: accept      # accept | drop | reject
    log: false
    comment: teks bebas
```

Rule dievaluasi dari atas ke bawah. Rule yang mencakup IPv4 dan IPv6 sekaligus
otomatis dipecah menjadi satu baris nftables per keluarga alamat.

## Pengembangan

```sh
make test     # unit test + validasi ruleset dengan parser nft asli
```

## Roadmap

- [x] Halaman edit interface & route di web UI (menu Jaringan)
- [x] Viewer log drop real-time
- [x] Grafik trafik per interface
- [x] WireGuard untuk akses remote dan site-to-site
- [x] Blocklist IP otomatis (feed, manual, auto-ban scanner)
- [x] IDS/IPS Suricata (af-packet & NFQUEUE fail-open)
- [x] NAT (port forward, source NAT) dan multi-WAN failover/load balancing
- [x] Manajemen terpusat banyak firewall
- [x] Kontrol aplikasi per zona dengan jadwal
- [x] Routing dinamis OSPF dan BGP (FRR)
- [x] RADIUS untuk login panel dan captive portal
- [x] Policy-based routing (per zona/alamat/port, failover atau strict)
- [x] SNMP v2c/v3 dengan trap
- [x] Menu samping bisa dilipat dan dicari
- [x] Update keamanan Debian dari panel (cek harian, otomatis, reboot)
- [x] SSL inspection (proxy HTTPS transparan, blokir URL, bypass)
- [x] Login panel dengan LDAP / Active Directory
- [x] Captive portal (klik, password, voucher)
- [x] OpenVPN remote access dengan PKI bawaan
- [x] IPsec site-to-site (route-based, strongSwan)
- [x] REST API dengan token dan spesifikasi OpenAPI
- [x] High availability: VRRP, sinkronisasi koneksi dan konfigurasi
- [x] QoS: CAKE shaping, prioritas trafik, batas bandwidth
- [x] Beberapa akun admin dengan role dan 2FA (TOTP)
- [x] Backup/restore terenkripsi dan riwayat versi konfigurasi
- [x] Notifikasi (email, webhook, Telegram), syslog remote, laporan
- [x] Geo-IP blocking (blokir / hanya izinkan per negara)
- [x] DHCP server/relay, DNS resolver dengan filter domain, NTP
- [x] Anti-DDoS (batas per IP, per layanan, anti-spoofing, ban otomatis)
- [x] Halaman blokir untuk situs di blocklist
- [x] ISO installer (Debian 13 netboot + preseed + wizard setup awal)
- [ ] Image qcow2 siap pakai untuk Proxmox
