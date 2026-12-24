# MEWING VPN — Rust Edition (`vpnctl`)

Installer & panel VPN untuk VPS Ubuntu: **SSH, Dropbear, Xray (Vmess, Vless, Trojan, Shadowsocks — WS & gRPC), Nginx, HAProxy, OpenVPN, ws (ePro)**.
Semua menu, manajemen akun, limit, kuota, backup, dan installer sudah ditulis ulang ke **Rust**.

- Kode crate: [`rust/`](rust/) — detail modul & catatan tiap tahap: [`rust/README.md`](rust/README.md)
- Xray yang diuji: **v26.12.22** (latest)
- `cargo test` → **50 lulus** · `vpnctl selftest` → **11 check**

---

## Daftar Isi

1. [Arsitektur & Port](#arsitektur--port)
2. [Prasyarat & DNS](#prasyarat--dns)
3. [Instalasi Awal (VPS baru)](#instalasi-awal-vps-baru)
4. [Setelah Instalasi: Login & Menu](#setelah-instalasi-login--menu)
5. [Dokumentasi Perintah](#dokumentasi-perintah)
6. [Service, Timer & File Penting](#service-timer--file-penting)
7. [Kartu Akun & Simpan Link](#kartu-akun--simpan-link)
8. [Troubleshooting](#troubleshooting)
9. [Pengembangan & Test](#pengembangan--test)
10. [Kompatibilitas Xray v26 & Keamanan](#kompatibilitas-xray-v26--keamanan)

---

## Arsitektur & Port

```
KLIEN ──► HAProxy (443/8443 TLS · 80/8080/8880 HTTP · 222-1000 multiport)
            └──► Nginx :1010 (WS: /vless /vmess /trojan-ws /ss-ws)
                 Nginx :1013 (gRPC: /vless-grpc /vmess-grpc /trojan-grpc /ss-grpc)
                 Nginx :81   (static TLS — kartu akun /var/www/html)
            └──► Xray core 127.0.0.1:10000 (api) + 10001-10008 (WS/gRPC)
            └──► OpenSSH 22/2222/2223 · Dropbear 109/143 · OpenVPN 1194 · ws 10015/10012
```

| Port publik | Protokol / Fungsi |
|---|---|
| `22, 2222, 2223` | OpenSSH |
| `109, 143` | Dropbear |
| `80, 8080, 8880` (+`55`) | WS non-TLS (HTTP) |
| `443, 8443` | TLS / WS / gRPC |
| `81` | HTTPS statis (root `/var/www/html`, kartu akun) |
| `10000–10008` | Xray internal (loopback) |

| Inbound internal | Protokol | Path / Service |
|---|---|---|
| `10001` | VLESS WS | `/vless` |
| `10002` | VMESS WS | `/vmess` |
| `10003` | Trojan WS | `/trojan-ws` |
| `10004` | Shadowsocks WS | `/ss-ws` |
| `10005` | VLESS gRPC | `vless-grpc` |
| `10006` | VMESS gRPC | `vmess-grpc` |
| `10007` | Trojan gRPC | `trojan-grpc` |
| `10008` | Shadowsocks gRPC | `ss-grpc` |

## Prasyarat & DNS

- VPS **Ubuntu 22.04 / 24.04** (x86_64), akses `root`, RAM ≥ 1 GB.
- Domain (mis. `vpn.example.com`) dengan **A record → IP VPS**, mode **DNS-only** (jangan diproxy Cloudflare) agar ACME/port 80 jalan.
- Port penting bebas: `22, 80, 81, 109, 143, 443, 2222, 2223, 8080, 8443, 8880`.

## Instalasi Awal (VPS baru)

Jalankan sebagai `root`:

```bash
# 1. Paket dasar untuk build
apt-get update && apt-get install -y curl git ca-certificates build-essential unzip

# 2. Rust toolchain
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
source "$HOME/.cargo/env"

# 3. Ambil kode & build
git clone https://github.com/TahuKhasBandung/MEWING.git
cd MEWING/rust
cargo build --release

# 4. Pasang binary
install -m755 target/release/vpnctl /usr/local/bin/vpnctl
vpnctl selftest        # 11 cek sandbox, live belum disentuh

# 5. Jalankan installer (pilih salah satu)
vpnctl install --domain vpn.example.com            # sertifikat self-signed
vpnctl install --domain vpn.example.com --acme     # coba Let's Encrypt via acme.sh, fallback self-signed
```

Yang dikerjakan `vpnctl install` (urut):

1. `apt-get install` paket: `haproxy nginx curl wget unzip jq openssl socat cron net-tools dropbear iptables`
2. Buat 20 direktori + DB: `/etc/{vmess,vless,trojan,shadowsocks}/.<p>.db`, `/etc/ssh/.ssh.db`, `/etc/bot/.bot.db`, `/etc/xray/ipvps`, `/run/xray`, …
3. Unduh **Xray core** (`Xray-linux-64.zip` → `/usr/local/bin/xray`) + **geoip/geosite Loyalsoldier** → `/usr/local/share/xray/`
4. `/etc/xray/config.json` dari `config/config.json` repo: buang komentar `#`, normalise (`api`+`stats`, outbounds `direct`/`blocked`, routing `api→api`, ganti `xxx` → domain), tulis `/etc/xray/domain`
5. `config/haproxy.cfg`, `config/nginx.conf`, `config/xray.conf` (ganti `xxx` → domain)
6. Sertifikat: self-signed openssl (default) / `--acme` → `/etc/xray/xray.crt|key` + `/etc/haproxy/hap.pem`
7. `/etc/systemd/system/xray.service` (`StartLimitIntervalSec=0`), `systemctl enable --now xray nginx haproxy`
8. Wrapper `/usr/local/sbin/menu`, symlink `/usr/bin/menu`, blok auto-menu di `/root/.profile`
9. Enable timer `vpnctl-*` bila ada
10. Tahap lanjutan (tanpa `--early`): timezone `Asia/Jakarta`, `rc-local`, IPv6 off, `files/sshd`, `config/dropbear.conf`, `udp-mini-1..3`, SlowDNS, `udp-custom.sh`, `vnstat`, OpenVPN, backup (`rclone.conf`, `/etc/msmtprc`, `ipserver`), swap 1 GB, `fail2ban` + banner `/etc/kyt.txt`, `ws` (ePro) + 11 aturan iptables BitTorrent, restart akhir.

### Opsi `vpnctl install`

| Flag | Arti |
|---|---|
| `--domain D` | domain utama (untuk config & kartu) |
| `--early` | berhenti setelah tahap awal (cert + service) |
| `--acme` | coba Let's Encrypt (`acme.sh` standalone), fallback self-signed |
| `--no-apt` | lewati `apt-get install` |
| `--force` | tulis ulang file yang ada (backup `.bak-<epoch>`) |
| `--dry-run` | tampilkan rencana saja, tidak menulis |
| `--repo URL` | ganti base URL raw GitHub template |

Uji cepat setelah selesai:

```bash
systemctl status xray                # harus active
vpnctl status
vpnctl selftest
curl -s --http1.1 -D - -o /dev/null https://vpn.example.com/vmess \
  -H 'Upgrade: websocket' -H 'Connection: Upgrade' \
  -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Sec-WebSocket-Version: 13' | head -1
# harus: HTTP/1.1 101 Switching Protocols
```

> **Pasang cert publik setelah instalasi (self-signed → Let's Encrypt):**
> tambahkan di blok nginx 1010: `location ^~ /.well-known/acme-challenge/ { root /var/www/html; }`,
> lalu `acme.sh --issue -d DOMAIN -w /var/www/html` dan
> `acme.sh --install-cert -d DOMAIN --key-file /etc/xray/xray.key --fullchain-file /etc/xray/xray.crt --reloadcmd "cat /etc/xray/xray.crt /etc/xray/xray.key > /etc/haproxy/hap.pem && systemctl restart haproxy nginx"`.
> **Wajib `restart`** haproxy & nginx — `reload` belum membaca cert baru.

## Setelah Instalasi: Login & Menu

Login SSH sebagai `root` → menu langsung terbuka (blok `/root/.profile`, sekali per sesi).
`q` keluar ke shell; ketik `menu` untuk membuka lagi.

Menu utama (20 item): `SSH, Vmess, Vless, Trojan, Shadowsocks, SSHWS, Dropbear, Domain, Quota, Selftest, Bot Telegram, Limit IP, Backup & Restore, Bandwidth, Running, Fix JSON, Port, Expire, Autokill, Others Settings`.

Di tiap layanan (`01`–`05`) ada **MANAGER**:

```
────────────────────────────────────────────────────────────
VMESS MANAGER
────────────────────────────────────────────────────────────
[01] Create
[02] Trial
[03] Renew
[04] Delete
[05] Check Login
[06] List Member
[07] List User Locked
[08] Lock
[09] Unlock
[10] Detail Account
[11] Change Limit IP
[12] Change Limit Quota
────────────────────────────────────────────────────────────
Input x or [ Ctrl+C ] » To-Exit
────────────────────────────────────────────────────────────
Select menu :
```

- `x` → kembali ke dashboard. Setelah tiap aksi → `Press any key to back on menu`.
- **Trial**: `CREATE TRIAL VMESS ACCOUNT` → `Input Minutes : N` → akun `Trial-XXXX` (1 GB / 1 IP) dihapus otomatis via transient timer systemd.
- Lock (xray) = klien dilepas dari config sementara DB tetap; Unlock = dipasang lagi. SSH lock = `passwd -l/-u`.

## Dokumentasi Perintah

### Akun Xray & SSH

| Perintah | Keterangan |
|---|---|
| `vpnctl accounts list` | daftar akun vless/vmess/trojan/shadowsocks |
| `vpnctl accounts add --proto P --user U --days N [--uuid X] [--quota GB] [--iplimit N] [--dry-run]` | tambah akun (restart xray otomatis, cetak kartu, simpan txt :81) |
| `vpnctl accounts remove --proto P --user U [--dry-run]` | hapus akun |
| `vpnctl accounts renew --proto P --user U --days N [--dry-run]` | perpanjang |
| `vpnctl accounts card --proto P --user U` | cetak ulang kartu + tulis file :81 |
| `vpnctl ssh list` / `ssh add --user U [--password P] --days N [--quota GB] [--iplimit N] [--system]` | akun SSH |
| `vpnctl ssh remove --user U [--system]` / `ssh renew --user U --days N` | hapus / perpanjang |
| `vpnctl ssh sessions` | sesi SSH aktif |

Opsi umum: `--config F` (default `/etc/xray/config.json`), `--db-dir D` (default `/etc`), `--no-restart`, `--dry-run`.

### Limit, kuota, expire

| Perintah | Keterangan |
|---|---|
| `vpnctl limit check [--apply]` | IP di access.log vs `/etc/kyt/limit/<proto>/ip/<user>`; `--apply` hapus yang over |
| `vpnctl quota check [--apply]` | stats Xray (`127.0.0.1:10000`) vs file kuota `/etc/<proto>/<user>`; `--apply` hapus yang over |
| `vpnctl expire [--apply] [--system]` | daftar/hapus akun kedaluwarsa |

Timer: `vpnctl-limit.timer` (2 menit) · `vpnctl-quota.timer` (5 menit) · `vpnctl-expire.timer` (harian 03:00).

### Utilitas

| Perintah | Keterangan |
|---|---|
| `vpnctl menu` | dashboard interaktif |
| `vpnctl status` | ringkasan akun + status config |
| `vpnctl ports` / `free <from> <count>` | port terpakai (`/proc/net/*`) / saran port bebas |
| `vpnctl xray check [file]` | inspeksi config xray |
| `vpnctl fix-json [--apply]` | buang komentar `#` → JSON ketat (backup) |
| `vpnctl backup [--to F]` / `restore F` | arsip `/etc/{xray,vmess,vless,trojan,shadowsocks,ssh,kyt,limit,bot}` |
| `vpnctl clearlog [--apply]` | kosongkan log xray/nginx |
| `vpnctl domain [D] [--apply]` | lihat / ganti domain |
| `vpnctl autokill on\|off\|status` | toggle `vpnctl-limit.timer` |
| `vpnctl selftest` | 11 cek sandbox `/tmp` |
| `vpnctl py <module\|file.py> [args]` | jembatan Python (`VPNCTL_PYTHON` override) |
| `vpnctl bot status\|run` | cek/jalankan bot `kyt` (`python3 -m kyt`) |

### Instalasi & lainnya

| Perintah | Keterangan |
|---|---|
| `vpnctl install [...]` | installer pengganti `main.sh` |
| `vpnctl update [--dry-run] [--no-build]` | tarik `rust/` terbaru dari GitHub → build → install |
| `vpnctl warp [cmd]` | Warp Manager 16 item / subperintah `warp.sh` |
| `vpnctl license [--url URL]` | cek IP ini di `zta/permision` (ALLOWED exit 0 / DENIED exit 1) |
| `vpnctl uninstall [--dry-run]` | lepas NoobzVpn-Server |

## Service, Timer & File Penting

| Path | Isi |
|---|---|
| `/etc/xray/config.json` | config Xray (JSON ketat; 10000 api + 10001–10008 WS/gRPC, loopback) |
| `/etc/xray/domain` | domain aktif |
| `/etc/xray/xray.crt` · `xray.key` | cert TLS (nginx :81) |
| `/etc/haproxy/hap.pem` | cert+key HAProxy |
| `/etc/haproxy/haproxy.cfg`, `/etc/nginx/conf.d/xray.conf` | routing TLS/HTTP/WS |
| `/etc/{vmess,vless,trojan,shadowsocks}/.<p>.db` | DB akun (`### user exp uuid quota iplimit`) |
| `/etc/ssh/.ssh.db` | DB SSH (`#ssh# user pass quota iplimit "DD Mon, YYYY"`) |
| `/etc/kyt/limit/<proto>/ip/<user>` | batas IP |
| `/etc/<proto>/<user>` · `/etc/ssh/<user>` | kuota (byte) |
| `/var/www/html/<proto>-<user>.txt` | kartu akun (`https://domain:81/...`) |
| `/var/lib/vpnctl/bw.json`, `geo.txt` | state bandwidth, cache geo/ISP |
| `/var/log/xray/{access,error}.log` | log Xray |

## Kartu Akun & Simpan Link

Setiap create akun (CLI/menu) otomatis mencetak kartu dan menulis file `:81`:

```
◇━━━━━━━━━━━━━━━━━◇
      ⟨Vmess Account⟩
◇━━━━━━━━━━━━━━━━━◇
» Server: 🇮🇩 Indonesia
» Tipe Paket: 📱 Reguler
» Limit Login : 4 IP
» Remarks : user
» Host Server : vpn.example.com
» Port TLS    : 443,8443
» Port NTLS   : 80,8080,8880
» UUID    : xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
» NetWork     : (WS) or (gRPC)
» Path        : /vmess
» ServiceName : vmess-grpc
◇━━━━━━━━━━━━━━━━━◇
» URL TLS    :  vmess://...   (443, tls, ws)
» URL HTTP   :  vmess://...   (80, none, ws)
» URL gRPC   :  vmess://...   (443, tls, grpc)
◇━━━━━━━━━━━━━━━━━◇
⟨Link Save Account⟩
https://vpn.example.com:81/vmess-user.txt
◇━━━━━━━━━━━━━━━━━◇
» Expired Until: 2026-12-31
◇━━━━━━━━━━━━━━━━━◇
```


### Petunjuk di dalam menu

- Dashboard menampilkan status layanan berwarna (ON hijau / OFF merah), jumlah akun per protokol + total, **umur sertifikat TLS** (`Cert TLS: N hari lagi`), dan status timer (`limit/quota/expire`).
- Setiap baris MANAGER diberi **deskripsi singkat** di sebelahnya, header menampilkan jumlah `akun` + `locked`.
- Ketik `?` di dashboard → halaman **BANTUAN / PENJELASAN MENU** (arti tiap nomor 01–20).
- Ketik `?` di dalam MANAGER → bantuan 12 aksi (Create…Change Limit Quota).
- Input salah → pesan `pilihan tidak valid` + petunjuk; `x` = kembali, `q` = keluar.

## Troubleshooting

| Gejala | Penyebab & solusi |
|---|---|
| Semua klien **Timeout** | Domain NXDOMAIN / bukan IP VPS. Cek `dig +short DOMAIN`, samakan `/etc/xray/domain`. |
| `invalid user > user do not exist` | Akun tertulis di config tapi xray belum reload → `systemctl restart xray` (vpnctl sekarang otomatis). |
| Restart beruntun gagal `start-limit-hit` | Sudah diatasi: `StartLimitIntervalSec=0` di `xray.service`. |
| Connect tapi data mati, log `non existing outTag: direct` | Routing mengacu tag yang tidak ada → outbounds `direct`/`blocked` + routing minimal (installer menormalkan). |
| `xray api statsquery` gagal dial | Config butuh `api` + `stats` + rule `inboundTag ["api"] → outboundTag "api"`. |
| Cert ditolak / perlu allow-insecure | Masih self-signed; pasang cert LE lalu **restart** haproxy & nginx. |
| Speedtest ~30 Mbps | Batas egress paket VPS (upload ±3–4 MB/s; ingress ±130 MB/s). BBR+fq aktif (`/etc/sysctl.d/99-bbr.conf`). |
| `menu` tidak ketemu | Pastikan `/usr/local/sbin/menu` ada & `/usr/bin/menu` symlink; cek `$PATH`. |
| Port bentrok | `vpnctl free <from> <count>`; HAProxy bind `222–1000`. |

## Pengembangan & Test

```bash
cd rust
export PATH="$HOME/.cargo/bin:$PATH"
cargo test           # 50 tes
cargo build --release
install -m755 target/release/vpnctl /usr/local/bin/vpnctl
vpnctl selftest
```

Peta modul: `main.rs` (CLI), `menu.rs` (dashboard & MANAGER), `accounts.rs`/`ssh.rs` (DB & config), `card.rs` (kartu/link), `bw.rs`+`sysinfo.rs` (panel), `limit.rs`/`quota.rs`, `ops.rs` (expire/fix/backup), `install.rs` (installer), `extras.rs` (update/warp/license/uninstall), `pybridge.rs`, `selftest.rs`. Detail per tahap ada di [`rust/README.md`](rust/README.md).

## Kompatibilitas Xray v26 & Keamanan

- Diuji dengan **Xray v26.12.22** (latest). `xray run -test` → `Configuration OK`.
- Xray v26 memberi warning **deprecated** untuk: WebSocket transport, gRPC, VMess, Trojan, Shadowsocks, outbound `blackhole`. Semua masih berfungsi; bila rilis mendatang menghapusnya, migrasi ke XHTTP + VLESS Encryption.
- Link klien (vmess/vless/trojan/ss) kompatibel dengan v2rayNG, NekoBox, Hiddify, sing-box, dll.
- Kredensial lama di repo (`files/cf.sh`, `files/key.pem`) bersifat publik dan tidak dipakai runtime Rust — rotasi bila perlu.
- Setelah instalasi: ganti password `root`, pertimbangkan `PasswordAuthentication no` + SSH key.
