# vpnctl — MEWING tunnel helper, port ke Rust

Pengganti bertahap untuk `MEWING/main.sh` (bash) + `zta`. Mulai dari bagian
yang aman: **baca-saja, tidak menyentuh service yang sedang jalan**.

## Status

| Tahap | Isi | Status |
|---|---|---|
| 1 | audit port dari `/proc/net/*`, saran port bebas, inspeksi `xray config.json` | selesai |
| 2 | operasi akun VLESS/VMess/Trojan: list/add/remove/renew, JSON asli + backup + atomic write | selesai |
| 3 | shadowsocks, akun SSH | selesai |
| 4 | limit IP per-user (`limit check`) | selesai |
| 5 | quota downlink (`quota check` via `xray api stats`) + sesi & limit SSH (`ssh sessions`, `ssh limit`) | selesai |
| 6 | `status`, `expire` (delexp), `fix-json` (config → JSON ketat, backup) | selesai |
| 7 | menu interaktif `vpnctl menu` | selesai |
| 8 (live) | xray dipasang + config live jadi JSON ketat + service jalan | selesai 2026-12-23 |
| 9 | jembatan Python (`pybridge`, `vpnctl py`, `vpnctl bot status\|run`) | selesai |
| 10 | `vpnctl selftest` + instalasi binary ke `/usr/local/bin/vpnctl` | selesai |
| 11 | menu dashboard gaya WIBU (info sistem, status service, jumlah akun, panel bandwidth, 20 item + submenu) | selesai |
| 12 | kartu akun setelah create (Vmess/Vless/Trojan/Shadowsocks) + simpan ke web root (:81) | selesai |

## Build & jalan

```bash
export PATH=$HOME/.cargo/bin:$PATH
cd /opt/mewing-rs
cargo test                 # 3 tes
cargo build --release      # target/release/vpnctl
./target/release/vpnctl ports
./target/release/vpnctl free 3000 5
./target/release/vpnctl xray check /etc/xray/config.json
```

## Perintah akun (tahap 2)

```bash
./target/release/vpnctl accounts list
./target/release/vpnctl accounts add --proto vless --user demo --days 7 --dry-run
./target/release/vpnctl accounts add --proto trojan --user demo --days 30 --uuid <uuid>
./target/release/vpnctl accounts remove --proto vless --user demo
./target/release/vpnctl accounts renew  --proto vless --user demo --days 30
```

- `--config` (default `/etc/xray/config.json`) dan `--db-dir` (default `/etc`) bisa diarahkan ke
  salinan untuk uji coba; `--dry-run` tidak menulis apa pun.
- `add` menambah klien ke **semua** inbound dengan protocol itu (WS + gRPC) dan menambah baris
  di `/etc/<proto>/.<proto>.db` dengan format yang sama seperti menu bash (`#&` vless, `###` vmess,
  `#!` trojan). Config ditulis sebagai **JSON ketat** (komentar marker dibuang), dengan backup
  `config.bak-<epoch>` dan tulis atomik.

## SSH & shadowsocks (tahap 3)

```bash
./target/release/vpnctl ssh list
./target/release/vpnctl ssh add --user budi --password pw123 --days 7 --quota 10 --iplimit 2   # DB saja
./target/release/vpnctl ssh add --user budi --days 7 --system   # + useradd/passwd/chage di OS
./target/release/vpnctl ssh remove --user budi [--system]
./target/release/vpnctl ssh renew  --user budi --days 30 [--system]
./target/release/vpnctl accounts add --proto shadowsocks --user ssdemo --days 5 --config … --db-dir …
```

- Format `.ssh.db` sama dengan `menu/addssh`: `#ssh# <user> <pass> <quotaGB> <iplimit> "<DD Mon, YYYY>"`; header lain dipertahankan.
- `--system` menjalankan `useradd -e -s /bin/false -M`, `passwd`, `userdel`, `chage -E` seperti bash; default **off** supaya aman diuji.
- Shadowsocks: klien `{password, method: aes-128-gcm, email}` masuk ke inbound 10004 & 10008; DB `/etc/shadowsocks/.shadowsocks.db` dengan format `### user exp uuid`. Semua DB protokol kini memakai awalan `###` + kolom `quota iplimit` untuk vless/vmess/trojan (sesuai `menu/add*`).
- Enforcement limit/quota masih di script lama (`files/limit-ip*`, `limittrojan.service` dll.) — belum di-port.

## Limit IP (tahap 4)

```bash
./target/release/vpnctl limit check                       # baca /var/log/xray/access.log + /etc/kyt/limit
./target/release/vpnctl limit check --log F --limit-dir D --config F --db-dir D --apply
```

- Port dari `files/limit-ip`: hitung **IP unik per user** dari token setelah `from` di access.log (bukan semua token — host tujuan seperti `tcp:x.com:443` tidak ikut dihitung), bandingkan dengan `/etc/kyt/limit/<proto>/ip/<user>`.
- `--apply` menghapus user lewat `accounts::remove` (config + `.db` + file limit). Tidak me-restart xray (bash melakukannya); tidak mengirim notif Telegram.

## Quota & limit SSH (tahap 5)

```bash
./target/release/vpnctl quota check [--proto vless] [--xray-bin /usr/local/bin/xray] [--apply]
./target/release/vpnctl ssh sessions --log /var/log/auth.log
./target/release/vpnctl ssh limit --log /var/log/auth.log --limit-dir /etc/kyt/limit [--apply]
```

- `quota check`: mengikuti `/etc/xray/limit.{vmess,vless,trojan}` — ambil `user>>>U>>>traffic>>>downlink` lewat
  `xray api stats --server=127.0.0.1:10000`, tambahkan ke counter `/etc/limit/<proto>/<user>`, reset counter,
  bandingkan dengan file kuota `/etc/<proto>/<user>` (byte). `--apply` menghapus user lewat `accounts::remove`
  + file kuota/counter.
- `ssh sessions`: port `menu/cekssh` — parsing `Accepted (password|publickey) for U from IP` (sshd) dan
  `Password auth succeeded for 'U' from IP` (dropbear) dari auth.log, hanya untuk PID yang masih hidup.
- `ssh limit`: port `files/limitssh-ip` — hitung sesi per user, bandingkan `/etc/kyt/limit/ssh/ip/<user>`;
  `--apply` menjalankan `passwd -l U` lalu mengantre `passwd -u U` lewat `at now + 15 minutes`.
- Tidak me-restart service dan tidak mengirim notif Telegram (itu tetap di skrip bash).

## Status, expire, fix-json (tahap 6)

```bash
./target/release/vpnctl status [--db-dir /etc] [--config /etc/xray/config.json]
./target/release/vpnctl expire [--apply] [--system]     # port menu/delexp
./target/release/vpnctl fix-json [--apply]              # komentar # dibuang, JSON ketat, backup config.bak-<ts>
```

- `expire`: akun Xray (dari `.db`, format `YYYY-MM-DD`) dan akun SSH (format `"DD Mon, YYYY"`) yang tanggalnya lewat hari ini (UTC); `--apply` menghapus (xray via `accounts::remove`, ssh via `ssh::remove` + `--system` untuk `userdel`).
- `fix-json`: membuang baris komentar `#` dari `/etc/xray/config.json` dan menulis ulang sebagai JSON ketat (9 inbound tetap), backup otomatis. Ini langkah prasyarat sebelum xray bisa start normal.
- `status`: ringkasan jumlah akun per protokol, jumlah kedaluwarsa, status strict JSON config, dan jumlah port terpakai.

## Menu interaktif (tahap 7)

```bash
./target/release/vpnctl menu [--config F] [--db-dir D]
```

Menu bernomor: 1 status, 2 daftar akun, 3 tambah xray, 4 hapus xray, 5 renew xray,
6 tambah SSH, 7 hapus SSH, 8 limit IP, 9 quota (info), 10 expire, 11 fix-json, 12 port, q keluar.
Prompt dibaca dari stdin sehingga bisa diuji dengan input berskrip (`printf '3\nvless\nbudi\n\n7\n10\n2\nq\n' | vpnctl menu`).
Tambah xray juga membuat file kuota `/etc/<proto>/<user>` (byte) dan file limit IP
`/etc/kyt/limit/<proto>/ip/<user>` seperti `menu/addvless`.

## Perintah lain

- `vpnctl ports` — daftar port yang terpakai (TCP listen + UDP bound, v4/v6), dibaca
  langsung dari `/proc/net/tcp*` dan `/proc/net/udp*`, tanpa memanggil `ss`.
- `vpnctl free <dari> <jumlah>` — port bebas pertama yang **tidak** ada di tabel di atas.
- `vpnctl xray check [file]` — cek `/etc/xray/config.json`: apakah JSON ketat,
  jumlah inbound, port/protokol/network/jumlah klien. Config lama memakai baris
  penanda `#vless` dst. sehingga JSON-nya tidak valid; perintah ini melaporkan itu
  dan tetap bisa membacanya setelah komentar dibuang.

## Catatan

- Port yang sudah dipakai di VPS ini antara lain `22, 53, 55, 80, 81, 109, 143, 222-1000,
  1010, 1012, 1013, 1014, 1194, 2222, 2223, 3000, 3010, 3020, 3443, 8317, 8853, 8899`.
  Jangan pilih port di rentang itu tanpa cek `vpnctl ports`.
- `xray` saat ini `inactive` dan `/etc/xray/config.json` belum valid JSON —
  itu kandidat utama perbaikan tahap 2.


## Langkah live yang sudah dilakukan (2026-12-23)

- Xray **v26.12.22** dipasang ke `/usr/local/bin/xray` (sebelumnya binary belum ada; zip diverifikasi SHA-256 `70d9c5ea…`).
- `geoip.dat`/`geosite.dat` dari zip Xray membuat error `illegal ip rule: geoip:us … EOF`; diganti dengan rilis
  **Loyalsoldier/v2ray-rules-dat** (sama seperti `main.sh`) di `/usr/local/share/xray/`.
- `/etc/xray/config.json` dikonversi ke JSON ketat oleh `vpnctl fix-json --apply` (backup `config.bak-1798004218`).
- `/var/log/xray/*` di-`chown www-data` (sebelumnya root, xray gagal dengan `permission denied`).
- `xray` sekarang `enabled` + `active`, listen 10000–10008 (loopback); handshake `/vless` lewat 443 → **101 Switching Protocols**.
- Uji akun: tambah `demo` (vless) → `xray run -test` OK → restart → hapus lagi → OK.


## Jembatan Python (tahap 9)

Dua cara menghubungkan Rust → Python:

1. **Spawn `python3` (dipakai di sini, tanpa dependency build)** — `vpnctl py <module|file.py> [args...]`
   menjalankan `python3 -m <module> args…` (atau `python3 file.py …`), stdout/stderr diteruskan, exit code
   dipertahankan. Contoh: `vpnctl py platform`, `vpnctl py kyt`.
   `vpnctl bot status` mengecek `kyt.service`; `vpnctl bot run` menjalankan `python3 -m kyt`.
   Interpreter bisa diganti lewat env `VPNCTL_PYTHON` (default `python3`).
2. **Embed via pyo3 (belum dipakai)** — butuh header `python3-dev` dan link ke interpreter yang sama;
   tidak sepadan untuk bot yang memang jalan sebagai service sendiri (`/usr/bin/python3 -m kyt`).

Bagian yang tetap Python: `bot/kyt.zip` (paket `kyt`, `modules/dist/*` dilindungi pyarmor + `_pytransform.so`).
Bagian yang tetap binary vendor: `files/udp-mini`, `files/ws`, `/usr/bin/xray` (upstream).


## Selftest (tahap 10)

`vpnctl selftest` menjalankan semua operasi pada salinan sementara di /tmp (live `/etc/xray`
tidak disentuh) dan mencetak PASS/FAIL per langkah: port/free, add/list/renew/remove 4 proto,
validitas JSON, ssh db, quota + apply, limit IP, expire, fix-json, backup, python bridge,
dan status JSON live. Exit 1 jika ada yang gagal.

Instalasi binary: `install -m755 target/release/vpnctl /usr/local/bin/vpnctl`
(sudah dilakukan 2026-12-23; `vpnctl selftest` → 11 check, 0 gagal; md5 `/etc/xray/config.json`
tetap `f0a13a42…` sebelum/sesudah).


## Menu dashboard (tahap 11)

`vpnctl menu` (alias `menu`) sekarang bergaya dashboard:
- header `RANNNXTUNELING VPN PROJECT`, kotak info (OS, ISP, Kota, RAM, CPU, Uptime, IP VPS, Waktu WIB, Domain, Nameserver)
  — ISP/Kota/IP di-cache 1 hari di `/var/lib/vpnctl/geo.txt`, CPU dari /proc/stat (200 ms), RAM /proc/meminfo, uptime /proc/uptime
- baris status layanan yang benar-benar ada di script: `SSH`, `DROPBEAR`, `NGINX`, `XRAY`, `HAPROXY` (ON/OFF dari systemd)
- jumlah akun `SSH / VMESS / VLESS / TROJAN / SHADOWSOCKS` dari DB
- 20 item dua kolom + submenu: SSH/Vmess/Vless/Trojan/Shadowsocks (daftar/tambah/hapus/renew),
  SSHWS, Dropbear, Domain, Quota, Selftest, Bot Telegram, Limit IP, Backup & Restore, Bandwidth, Running,
  Fix JSON, Port, Expire, Autokill, Others Settings (clearlog, python bridge, reboot)
- panel bandwidth `Today / Yesterday / Month / Total` dari `xray api statsquery` (state di `/var/lib/vpnctl/bw.json`,
  tahan restart xray — counter reset terdeteksi)
- `src/sysinfo.rs`, `src/bw.rs` baru; `cargo test` 37 lulus


## Kartu akun (tahap 12)

Setelah `accounts add` (CLI maupun menu) otomatis mencetak kartu gaya WIBU:
`◇━━◇ ⟨Vmess Account⟩`, Server/Tipe Paket/Limit Login/Remarks/Host Server,
Port TLS `443,8443`, Port NTLS `80,8080,8880` (2086 tidak di-bind di script ini),
UUID/Password, NetWork, Path, ServiceName, URL TLS / HTTP / gRPC, ⟨Link Save Account⟩, Expired Until.

- File kartu ditulis ke `/var/www/html/<proto>-<user>.txt` → `https://<domain>:81/<proto>-<user>.txt`
  (nginx listen 81 ssl, root /var/www/html).
- Link dibangun di `src/card.rs`: vmess = base64 JSON v2rayN (net ws/grpc, tls tls/none),
  vless = query `security=tls|none&type=ws|grpc&serviceName=...`, trojan = `trojan://pw@host:443?...`,
  shadowsocks = `ss://base64(aes-128-gcm:pw)@host:443?plugin=v2ray-plugin;tls;host=...;path=...`.
- `vpnctl accounts card --proto vmess --user Denji` → cetak ulang kartu + simpan ulang file.
- Domain diambil dari `/etc/xray/domain` (override env `VPNCTL_DOMAIN_FILE`), web root env `VPNCTL_WWW_DIR`.
- Diuji live: akun vmess `Denji` dibuat → klien Xray v26 lewat WS port 80 → `curl -x socks5` keluar IP 43.156.127.249, HTTP 200.

## Auto-restart xray

`accounts add` / `accounts remove` (CLI & menu) sekarang otomatis `systemctl restart xray`
setelah menulis config supaya klien baru langsung aktif (sebelumnya akun baru ditolak
`invalid user > user do not exist` sampai restart manual). Lewati dengan `--no-restart`.


## Manager menu per layanan (tahap 14)

Submenu SSH/Vmess/Vless/Trojan/Shadowsocks sekarang bergaya WIBU "MANAGER":
header `VMESS MANAGER`, 12 item, footer `Input x or [ Ctrl+C ] » To-Exit`, prompt `Select menu : `.

[01] Create · [02] Trial (Trial-XXXX, default 1 hari / 2 GB / 2 IP) · [03] Renew · [04] Delete ·
[05] Check Login (xray: email terakhir di access.log; ssh: `who`) · [06] List Member ·
[07] List User Locked (xray: ada di DB tapi tidak di config; ssh: `passwd -S` = L) ·
[08] Lock (xray: klien dilepas dari config, DB tetap; ssh: `passwd -l`) ·
[09] Unlock (pasang lagi dari DB / `passwd -u`) · [10] Detail Account (kartu penuh) ·
[11] Change Limit IP (DB + `/etc/kyt/limit/<proto>/ip/<user>`) ·
[12] Change Limit Quota (DB + `/etc/<proto>/<user>` bytes; ssh `/etc/ssh/<user>`).

Helper baru di `accounts.rs`: `in_config`, `locked_users`, `lock_client`, `unlock_client`,
`set_ip_limit`, `set_quota`. tests 43 lulus.


## Pause setelah aksi (tahap 15)

Semua aksi menu (dashboard maupun MANAGER) berhenti dulu di `Tekan Enter untuk lanjut...` sebelum
layar digambar ulang, supaya output penting (kartu akun / hasil list) tidak langsung tergeser
keluar layar. `x` di MANAGER kembali ke dashboard, `q`/`0` keluar.


## Trial ala WIBU (tahap 16)

`[02] Trial` di MANAGER sekarang mengikuti alur video:
`CREATE TRIAL <PROTO> ACCOUNT` → `Note: Input Hanya angka saja / Contoh: 30` → `Input Minutes : N`.
Akun dibuat `Trial-XXXX` (default quota 1 GB, limit IP 1), lalu:
`Dibuat Pada : 23 Dec, 2026`, `Aktif Selama : N Minutes`, dan penghapusan otomatis dijadwalkan
dengan `systemd-run --on-active=Nmin --unit=trial-<proto>-<user>` yang menjalankan
`vpnctl accounts remove --proto <p> --user <u>` (SSH: `vpnctl ssh remove --user u --system`).
Semua pause menu berbunyi `Press any key to back on menu` dan di TTY menunggu satu tombol
(`stty -icanon`) tanpa Enter; pada input pipa/tes cukup satu baris.


## Auto-menu saat login + ganti layar (tahap 17)

- `/root/.profile` menjalankan `/usr/local/sbin/menu` otomatis saat login SSH interaktif
  (`[ -t 1 ] && [ -n "$SSH_CONNECTION" ] && [ -z "$VPNCTL_MENU_SHOWN" ]`), sekali per sesi
  (env `VPNCTL_MENU_SHOWN=1` mencegah jalan lagi di subshell). Backup: `/root/.profile.bak-*`.
- Setiap redraw dashboard/MANAGER menulis `\x1b[2J\x1b[H` (clear) sehingga layar baru
  MENGGANTI layar lama, bukan menumpuk ke bawah. Exit manager (`x`) → dashboard bersih lagi;
  `q` → keluar.


## Installer Rust (tahap 18)

`vpnctl install` = port Rust tahap awal `main.sh` (idempoten, aman diulang):

1. `apt-get install` paket dasar (haproxy nginx curl wget unzip jq openssl socat cron net-tools dropbear iptables) — lewati dengan `--no-apt`
2. 20 direktori + file DB (`/etc/{vmess,vless,trojan,shadowsocks}/.<p>.db`, `.ssh.db`, `.bot.db`) + `/etc/xray/ipvps`
3. Xray core terbaru (`Xray-linux-64.zip` → `/usr/local/bin/xray`) + geoip/geosite Loyalsoldier → `/usr/local/share/xray`
4. config: ambil `config/config.json` repo → buang komentar `#` → `normalise_config()` (api+stats, outbounds `direct`/`blocked`, routing api→api, placeholder `xxx`→domain) → `/etc/xray/config.json`; `/etc/xray/domain`
5. `config/haproxy.cfg`, `config/nginx.conf`, `config/xray.conf` repo (`xxx`→domain)
6. sertifikat: self-signed openssl (default) atau `--acme` (acme.sh standalone) → `/etc/xray/xray.crt|key` + `/etc/haproxy/hap.pem`
7. `/etc/systemd/system/xray.service` + `systemctl enable --now xray nginx haproxy`
8. wrapper `/usr/local/sbin/menu` + symlink `/usr/bin/menu` + blok auto-menu di `/root/.profile`
9. enable timer `vpnctl-*` jika ada

Flag: `--domain D`, `--force` (tulis ulang file yang ada, backup `.bak-<epoch>`), `--no-apt`, `--acme`, `--dry-run`, `--repo URL`.
Tes: `normalise_config`, unit/profile text, write_file+backup (46 tests lulus). Dry-run live: 20 folder OK, file yang sudah ada SKIP.


## Installer lanjutan (tahap 19)

`vpnctl install` (tanpa `--early`) melanjutkan sisa `main.sh`:

- timezone Asia/Jakarta, `rc-local.service` + `/etc/rc.local`, IPv6 off (`99-disable-ipv6.conf`)
- `files/sshd` → `/etc/ssh/sshd_config` (skip kalau ada; restart ssh)
- `config/dropbear.conf` → `/etc/default/dropbear` (port 143 + 109)
- `files/udp-mini` → `/usr/local/kyt/udp-mini` + `udp-mini-1..3.service`
- SlowDNS (`files/nameserver`), udp-custom (`udp-custom.sh`)
- vnstat (apt + enable), openvpn (`files/openvpn`)
- backup: `config/rclone.conf`, `/etc/msmtprc`, `files/ipserver`
- swap 1G (kalau belum ada swap aktif) + fstab
- fail2ban + banner `/etc/kyt.txt` (`files/issue.net`) + `Banner` di sshd_config + `/usr/local/ddos`
- ePro ws: `files/ws` → `/usr/bin/ws`, `config/tun.conf`, `files/ws.service`, enable ws, `/usr/sbin/ftvpn`,
  11 aturan iptables FORWARD string (BitTorrent) + `iptables-save` + `netfilter-persistent save`
- final: restart xray/nginx/haproxy, enable ws/fail2ban/dropbear/cron/rc-local

Flag `--early` berhenti setelah bagian tahap awal. Dry-run live: 15 tahap tampil OK/SKIP; tests 47 lulus.


## Sisa script bash → Rust (tahap 20)

- `vpnctl update [--dry-run] [--no-build] [--repo URL] [--dir D]` — port `update.sh`:
  tarik `rust/` terbaru dari repo (Cargo.toml, Cargo.lock, README, 14 file src) → `cargo build --release` → install ke `/usr/local/bin/vpnctl`.
- `vpnctl warp` — Warp Manager 16 item (menu sama dengan `warp.sh`), atau langsung `vpnctl warp install|uninstall|restart|proxy|unproxy|wg|wg4|wg6|wgd|wgx|rwg|stopwg|status|version|help`; unduh `git.io/warp.sh` lalu jalankan perintahnya.
- `vpnctl license [--url URL]` — cek `zta/permision` untuk IP publik VPS: baris `<ip> <x> <YYYY-MM-DD>`; hari ini < tanggal → ALLOWED (exit 0), selain itu DENIED (exit 1).
- `vpnctl uninstall [--dry-run]` — port `files/uninstall.sh` (NoobzVpn-Server: stop/disable service, hapus unit, `/usr/bin/noobzvpns`, `/etc/noobzvpns`).
- `src/extras.rs`; tests 50 lulus.


### Petunjuk di dalam menu

- Dashboard menampilkan status layanan berwarna (ON hijau / OFF merah), jumlah akun per protokol + total, **umur sertifikat TLS** (`Cert TLS: N hari lagi`), dan status timer (`limit/quota/expire`).
- Setiap baris MANAGER diberi **deskripsi singkat** di sebelahnya, header menampilkan jumlah `akun` + `locked`.
- Ketik `?` di dashboard → halaman **BANTUAN / PENJELASAN MENU** (arti tiap nomor 01–20).
- Ketik `?` di dalam MANAGER → bantuan 12 aksi (Create…Change Limit Quota).
- Input salah → pesan `pilihan tidak valid` + petunjuk; `x` = kembali, `q` = keluar.
