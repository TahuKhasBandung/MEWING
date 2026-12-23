//! Dashboard-style interactive menu (WIBU-like layout, adapted to the
//! services that exist in this script: sshd, dropbear, nginx, xray, haproxy).
//!
//! Everything is written through the passed reader/writer so the whole flow
//! can be driven from a scripted stdin in tests.

use crate::accounts;
use crate::bw;
use crate::sysinfo;
use crate::{limit, ops, ssh};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

pub struct Ctx {
    pub cfg: PathBuf,
    pub db_dir: PathBuf,
    pub state_dir: PathBuf,
    pub domain_file: PathBuf,
    pub xray_bin: String,
    pub api: String,
    pub www_dir: PathBuf,
}

impl Ctx {
    pub fn live(cfg: &Path, db_dir: &Path) -> Ctx {
        Ctx {
            cfg: cfg.to_path_buf(),
            db_dir: db_dir.to_path_buf(),
            state_dir: PathBuf::from("/var/lib/vpnctl"),
            domain_file: PathBuf::from("/etc/xray/domain"),
            xray_bin: "/usr/local/bin/xray".into(),
            api: "127.0.0.1:10000".into(),
            www_dir: PathBuf::from(crate::card::SAVE_DIR),
        }
    }
}

const W: usize = 60;
const MANAGER_ITEMS: [&str; 12] = [
    "Create",
    "Trial",
    "Renew",
    "Delete",
    "Check Login",
    "List Member",
    "List User Locked",
    "Lock",
    "Unlock",
    "Detail Account",
    "Change Limit IP",
    "Change Limit Quota",
];

fn ask<R: BufRead>(r: &mut R) -> String {
    let mut s = String::new();
    let _ = r.read_line(&mut s);
    s.trim().to_string()
}

fn ask_prompt<R: BufRead, Wr: Write>(r: &mut R, w: &mut Wr, p: &str) -> String {
    let _ = write!(w, "{p}");
    let _ = w.flush();
    ask(r)
}

fn clear<Wr: Write>(w: &mut Wr) {
    // ganti layar (bukan scroll ke bawah)
    let _ = write!(w, "\x1b[2J\x1b[H");
    let _ = w.flush();
}

fn pause<R: BufRead, Wr: Write>(r: &mut R, w: &mut Wr) {
    let _ = write!(w, "\nPress any key to back on menu");
    let _ = w.flush();
    // Interaktif (TTY): cukup satu tombol tanpa Enter. Non-TTY (tes/pipe): baca satu baris.
    let tty = std::process::Command::new("sh")
        .args(["-c", "test -t 0 && test -t 1"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if tty {
        let _ = std::process::Command::new("sh")
            .args(["-c", "stty -icanon -echo; dd bs=1 count=1 of=/dev/null 2>/dev/null; stty icanon echo"])
            .status();
        let _ = writeln!(w);
    } else {
        let _ = ask(r);
    }
}

fn date_nice() -> String {
    let d = accounts::date_after(0);
    let p: Vec<i64> = d.split('-').filter_map(|x| x.parse().ok()).collect();
    if p.len() != 3 {
        return d;
    }
    const M: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let mi = (p[1] as usize).clamp(1, 12) - 1;
    format!("{:02} {}, {}", p[2], M[mi], p[0])
}

/// Hapus akun trial otomatis setelah `minutes` menit (systemd transient timer).
fn schedule_delete(ctx: &Ctx, proto: &str, user: &str, minutes: u32) {
    if ctx.cfg != Path::new("/etc/xray/config.json") || minutes == 0 {
        return;
    }
    let (unit, cmd) = if proto == "ssh" {
        (format!("trial-ssh-{user}"), format!("/usr/local/bin/vpnctl ssh remove --user {user} --system"))
    } else {
        (format!("trial-{proto}-{user}"), format!("/usr/local/bin/vpnctl accounts remove --proto {proto} --user {user}"))
    };
    let _ = std::process::Command::new("systemd-run")
        .args(["--quiet", &format!("--on-active={minutes}min"), &format!("--unit={unit}"), "/bin/sh", "-c", &cmd])
        .status();
}

fn pad(s: &str) -> String {
    let n = s.chars().count();
    if n >= W - 2 {
        s.chars().take(W - 2).collect()
    } else {
        format!("{s}{}", " ".repeat(W - 2 - n))
    }
}

fn rule<Wr: Write>(w: &mut Wr) {
    let _ = writeln!(w, "{}", "─".repeat(W));
}

fn box_line<Wr: Write>(w: &mut Wr, s: &str) {
    let _ = writeln!(w, "│{}│", pad(s));
}

fn box_top<Wr: Write>(w: &mut Wr) {
    let _ = writeln!(w, "┌{}┐", "─".repeat(W - 2));
}

fn box_bottom<Wr: Write>(w: &mut Wr) {
    let _ = writeln!(w, "└{}┘", "─".repeat(W - 2));
}

fn centered<Wr: Write>(w: &mut Wr, s: &str) {
    let inner = W - 2;
    let n = s.chars().count();
    let left = inner.saturating_sub(n) / 2;
    let _ = writeln!(w, "│{}{}{}│", " ".repeat(left), s, " ".repeat(inner.saturating_sub(n + left)));
}

/// "ON"/"OFF" from systemd.
fn onoff(unit: &str) -> &'static str {
    if sysinfo::service_on(unit) {
        "ON"
    } else {
        "OFF"
    }
}

fn counts(ctx: &Ctx) -> [(&'static str, usize); 5] {
    let n = |p: &str| accounts::read_db(&ctx.db_dir, p).len();
    let ssh_n = ssh::read_db(&ctx.db_dir.join("ssh/.ssh.db")).len();
    [
        ("SSH", ssh_n),
        ("VMESS", n("vmess")),
        ("VLESS", n("vless")),
        ("TROJAN", n("trojan")),
        ("SHADOWSOCKS", n("shadowsocks")),
    ]
}

fn first_client(ctx: &Ctx) -> (String, String) {
    for p in ["vless", "vmess", "trojan", "shadowsocks"] {
        if let Some(e) = accounts::read_db(&ctx.db_dir, p).into_iter().next() {
            let exp = if e.exp.trim().is_empty() { "Lifetime".into() } else { e.exp };
            return (e.user, exp);
        }
    }
    if let Some(e) = ssh::read_db(&ctx.db_dir.join("ssh/.ssh.db")).into_iter().next() {
        let exp = if e.exp.trim().is_empty() { "Lifetime".into() } else { e.exp };
        return (e.user, exp);
    }
    ("-".into(), "-".into())
}

fn draw<Wr: Write>(w: &mut Wr, ctx: &Ctx) {
    let geo = sysinfo::geo(&ctx.state_dir);
    let domain = sysinfo::read_domain(&ctx.domain_file);
    let st = bw::sample(&ctx.state_dir.join("bw.json"), &ctx.xray_bin, &ctx.api);
    let today = bw::wib_today();

    let _ = writeln!(w);
    box_top(w);
    centered(w, "RANNNXTUNELING VPN PROJECT");
    box_bottom(w);
    box_top(w);
    for (k, v) in [
        ("OS".to_string(), sysinfo::os_name()),
        ("ISP".into(), geo.isp),
        ("Kota".into(), geo.city),
        ("RAM".into(), format!("{} MB", sysinfo::ram_total_mb())),
        ("CPU Usage".into(), format!("{:.1}%", sysinfo::cpu_percent())),
        ("Uptime".into(), sysinfo::uptime_human()),
        ("IP VPS".into(), geo.ip),
        ("Waktu".into(), sysinfo::wib_time()),
        ("Domain".into(), if domain.is_empty() { "-".into() } else { domain }),
        ("Nameserver".into(), sysinfo::nameserver()),
    ] {
        box_line(w, &format!("  {k:<11}: {v}"));
    }
    box_bottom(w);
    rule(w);
    let _ = writeln!(
        w,
        "SSH: {}  DROPBEAR: {}  NGINX: {}  XRAY: {}  HAPROXY: {}",
        onoff("ssh"),
        onoff("dropbear"),
        onoff("nginx"),
        onoff("xray"),
        onoff("haproxy")
    );
    rule(w);
    let c = counts(ctx);
    let _ = writeln!(
        w,
        "{} : {}   {} : {}   {} : {}   {} : {}   {} : {}",
        c[0].0, c[0].1, c[1].0, c[1].1, c[2].0, c[2].1, c[3].0, c[3].1, c[4].0, c[4].1
    );
    rule(w);
    let _ = writeln!(w);
    let _ = writeln!(w, "Menu Options");
    let items: [(&str, &str, &str, &str); 10] = [
        ("01", "SSH", "11", "Bot Telegram"),
        ("02", "Vmess", "12", "Limit IP"),
        ("03", "Vless", "13", "Backup & Restore"),
        ("04", "Trojan", "14", "Bandwidth"),
        ("05", "Shadowsocks", "15", "Running"),
        ("06", "SSHWS", "16", "Fix JSON"),
        ("07", "Dropbear", "17", "Port"),
        ("08", "Domain", "18", "Expire"),
        ("09", "Quota", "19", "Autokill"),
        ("10", "Selftest", "20", "Others Settings"),
    ];
    for (l, ll, rn, rl) in items {
        let left = format!("[{l}] {ll}");
        let right = format!("[{rn}] {rl}");
        let _ = writeln!(w, "{:<28}{}", left, right);
    }
    rule(w);
    let (name, exp) = first_client(ctx);
    let _ = writeln!(w, "Nama Client : {name}");
    let _ = writeln!(w, "Expired Date: {exp}");
    rule(w);
    let _ = writeln!(w, "Today: {}   Yesterday: {}", bw::human(st.day_usage), bw::human(st.yesterday_usage(&today)));
    let _ = writeln!(w, "Month: {}   Total: {}", bw::human(st.month_usage), bw::human(st.total));
    rule(w);
}

// --------------------------------------------------------------------------
// account submenus

fn list_proto<Wr: Write>(w: &mut Wr, ctx: &Ctx, proto: &str) {
    let rows = accounts::read_db(&ctx.db_dir, proto);
    if rows.is_empty() {
        let _ = writeln!(w, "(kosong)");
    }
    for e in rows {
        let _ = writeln!(w, "{:<10} {:<16} exp {} quota={} iplimit={}", proto, e.user, e.exp, e.quota, e.iplimit);
    }
}

fn manager_frame<Wr: Write>(w: &mut Wr, title: &str) {
    let _ = writeln!(w);
    rule(w);
    let _ = writeln!(w, "{title}");
    rule(w);
    for (i, it) in MANAGER_ITEMS.iter().enumerate() {
        let _ = writeln!(w, "[{:02}] {}", i + 1, it);
    }
    rule(w);
    let _ = writeln!(w, "Input x or [ Ctrl+C ] » To-Exit");
    rule(w);
}

fn parse_choice(s: &str) -> Option<u32> {
    s.trim().parse::<u32>().ok().filter(|n| (1..=12).contains(n))
}

/// 4 random chars like the bash trial scripts (`Trial-` + X-Z0-9).
pub fn trial_suffix() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    const CS: &[u8] = b"XYZ0123456789";
    let mut n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0x1234abcd);
    n ^= (std::process::id() as u64) << 17;
    let mut s = String::new();
    for _ in 0..4 {
        n = n.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        s.push(CS[((n >> 33) as usize) % CS.len()] as char);
    }
    s
}

/// Create an xray account, write the quota/ip files, print the card and
/// restart xray so the client is live immediately.
fn create_xray<R: BufRead, Wr: Write>(
    r: &mut R,
    w: &mut Wr,
    ctx: &Ctx,
    proto: &str,
    user: String,
    uuid: Option<String>,
    days: u32,
    quota_gb: String,
    iplim: String,
) {
    let uuid_opt = uuid.as_deref().filter(|s| !s.is_empty());
    match accounts::add(&ctx.cfg, &ctx.db_dir, proto, &user, days, uuid_opt, &quota_gb, &iplim, false) {
        Ok(m) => {
            let _ = writeln!(w, "OK {m}");
            if let Ok(gb) = quota_gb.parse::<u64>() {
                if gb > 0 {
                    let dir = ctx.db_dir.join(proto);
                    let _ = std::fs::create_dir_all(&dir);
                    let _ = std::fs::write(dir.join(&user), format!("{}\n", gb * 1024 * 1024 * 1024));
                }
            }
            if let Ok(l) = iplim.parse::<usize>() {
                if l > 0 {
                    let dir = ctx.db_dir.join("kyt").join("limit").join(proto).join("ip");
                    let _ = std::fs::create_dir_all(&dir);
                    let _ = std::fs::write(dir.join(&user), format!("{l}\n"));
                }
            }
            let host = sysinfo::read_domain(&ctx.domain_file);
            if !host.is_empty() {
                let www = std::env::var("VPNCTL_WWW_DIR").unwrap_or_else(|_| crate::card::SAVE_DIR.into());
                let _ = crate::card::print_after_add(w, &ctx.db_dir, proto, &user, &host, &www);
            }
            let st = std::process::Command::new("systemctl").args(["restart", "xray"]).status();
            let _ = writeln!(w, "xray restart: {}", if st.map(|s| s.success()).unwrap_or(false) { "OK" } else { "GAGAL (cek manual)" });
        }
        Err(e) => {
            let _ = writeln!(w, "GAGAL: {e}");
        }
    }
    let _ = r;
}

/// Last time each user of `proto` was seen in the xray access log.
fn seen_users(ctx: &Ctx, proto: &str) -> Vec<(String, String)> {
    let log = std::fs::read_to_string("/var/log/xray/access.log").unwrap_or_default();
    let known: Vec<String> = accounts::read_db(&ctx.db_dir, proto).into_iter().map(|e| e.user).collect();
    let mut last: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for line in log.lines().rev().take(4000) {
        let Some(pos) = line.find("email: ") else { continue };
        let user = line[pos + 7..].split_whitespace().next().unwrap_or("").to_string();
        if user.is_empty() || !known.iter().any(|k| k == &user) {
            continue;
        }
        last.entry(user).or_insert_with(|| line.chars().take(19).collect());
    }
    last.into_iter().collect()
}

fn proto_submenu<R: BufRead, Wr: Write>(r: &mut R, w: &mut Wr, ctx: &Ctx, proto: &str) {
    loop {
        clear(w);
        manager_frame(w, &format!("{} MANAGER", proto.to_uppercase()));
        let ch = ask_prompt(r, w, "Select menu : ");
        if ch.eq_ignore_ascii_case("x") || ch.is_empty() {
            return;
        }
        let Some(n) = parse_choice(&ch) else {
            let _ = writeln!(w, "pilihan tidak dikenal");
            continue;
        };
        match n {
            1 => {
                let user = ask_prompt(r, w, "user: ");
                let uuid = ask_prompt(r, w, "uuid (kosong=acak): ");
                let days: u32 = ask_prompt(r, w, "hari: ").parse().unwrap_or(30);
                let quota = ask_prompt(r, w, "quota GB (0=tanpa): ");
                let iplim = ask_prompt(r, w, "limit IP (0=tanpa): ");
                create_xray(r, w, ctx, proto, user, Some(uuid), days, quota, iplim);
            }
            2 => {
                let _ = write!(
                    w,
                    "\nCREATE TRIAL {} ACCOUNT\n________________________\nNote: Input Hanya angka saja\nContoh: 30\n",
                    proto.to_uppercase()
                );
                let minutes: u32 = ask_prompt(r, w, "Input Minutes : ").parse().unwrap_or(30);
                let days = ((minutes + 1439) / 1440).max(1);
                let user = format!("Trial-{}", trial_suffix());
                create_xray(r, w, ctx, proto, user.clone(), None, days, "1".into(), "1".into());
                let _ = writeln!(w, "Dibuat Pada   : {}", date_nice());
                let _ = writeln!(w, "Aktif Selama  : {minutes} Minutes");
                schedule_delete(ctx, proto, &user, minutes);
            }
            3 => {
                let user = ask_prompt(r, w, "user: ");
                let days: u32 = ask_prompt(r, w, "hari: ").parse().unwrap_or(30);
                match accounts::renew(&ctx.db_dir, proto, &user, days, false) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            4 => {
                let user = ask_prompt(r, w, "user: ");
                match accounts::remove(&ctx.cfg, &ctx.db_dir, proto, &user, false) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                        restart_xray_if_live(ctx);
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            5 => {
                let rows = seen_users(ctx, proto);
                if rows.is_empty() {
                    let _ = writeln!(w, "belum ada login terlihat di log");
                }
                for (u, t) in rows {
                    let _ = writeln!(w, "{proto:<10} {u:<18} last login {t}");
                }
            }
            6 => list_proto(w, ctx, proto),
            7 => {
                let text = std::fs::read_to_string(&ctx.cfg).unwrap_or_default();
                if let Ok(cfg) = crate::parse_xray(&text) {
                    let locked = accounts::locked_users(&cfg, &ctx.db_dir, proto);
                    if locked.is_empty() {
                        let _ = writeln!(w, "tidak ada user yang di-lock");
                    }
                    for e in locked {
                        let _ = writeln!(w, "LOCKED {proto:<10} {:<18} exp {} uuid {}", e.user, e.exp, e.uuid);
                    }
                } else {
                    let _ = writeln!(w, "config tidak bisa diparse");
                }
            }
            8 => {
                let user = ask_prompt(r, w, "user: ");
                match accounts::lock_client(&ctx.cfg, proto, &user) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                        restart_xray_if_live(ctx);
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            9 => {
                let user = ask_prompt(r, w, "user: ");
                match accounts::unlock_client(&ctx.cfg, &ctx.db_dir, proto, &user) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                        restart_xray_if_live(ctx);
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            10 => {
                let user = ask_prompt(r, w, "user: ");
                let host = sysinfo::read_domain(&ctx.domain_file);
                let www = ctx.www_dir.to_string_lossy().to_string();
                if let Err(e) = crate::card::print_after_add(w, &ctx.db_dir, proto, &user, &host, &www) {
                    let _ = writeln!(w, "GAGAL: {e}");
                }
            }
            11 => {
                let user = ask_prompt(r, w, "user: ");
                let lim = ask_prompt(r, w, "limit IP baru: ");
                match accounts::set_ip_limit(&ctx.db_dir, proto, &user, &lim) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            12 => {
                let user = ask_prompt(r, w, "user: ");
                let gb = ask_prompt(r, w, "quota GB baru (0=tanpa): ");
                match accounts::set_quota(&ctx.db_dir, proto, &user, &gb) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            _ => {}
        }
        pause(r, w);
    }
}

fn ssh_who_users(db: &std::path::Path) -> Vec<(String, String)> {
    let out = std::process::Command::new("who").output();
    let Ok(o) = out else { return Vec::new() };
    let text = String::from_utf8_lossy(&o.stdout).to_string();
    let known: Vec<String> = ssh::read_db(db).into_iter().map(|e| e.user).collect();
    let mut v = Vec::new();
    for line in text.lines() {
        let mut f = line.split_whitespace();
        let Some(u) = f.next() else { continue };
        if !known.iter().any(|k| k == u) {
            continue;
        }
        let rest: Vec<&str> = line.split_whitespace().collect();
        let ip = rest.last().map(|s| s.trim_matches(|c| c == '(' || c == ')').to_string()).unwrap_or_default();
        v.push((u.to_string(), ip));
    }
    v
}

fn ssh_update<F: FnOnce(&mut ssh::SshEntry)>(db: &std::path::Path, user: &str, f: F) -> Result<(), String> {
    let mut v = ssh::read_db(db);
    let e = v.iter_mut().find(|e| e.user == user).ok_or_else(|| format!("user {user} tidak ada di .ssh.db"))?;
    f(e);
    ssh::write_db(db, &v).map_err(|e| e.to_string())
}

fn ssh_submenu<R: BufRead, Wr: Write>(r: &mut R, w: &mut Wr, ctx: &Ctx) {
    let db = ctx.db_dir.join("ssh/.ssh.db");
    loop {
        clear(w);
        manager_frame(w, "SSH MANAGER");
        let ch = ask_prompt(r, w, "Select menu : ");
        if ch.eq_ignore_ascii_case("x") || ch.is_empty() {
            return;
        }
        let Some(n) = parse_choice(&ch) else {
            let _ = writeln!(w, "pilihan tidak dikenal");
            continue;
        };
        match n {
            1 => {
                let user = ask_prompt(r, w, "user: ");
                let pw = ask_prompt(r, w, "password (kosong=acak): ");
                let days: u32 = ask_prompt(r, w, "hari: ").parse().unwrap_or(30);
                let quota = ask_prompt(r, w, "quota GB (0=tanpa): ");
                let iplim = ask_prompt(r, w, "limit IP (0=tanpa): ");
                let pw_opt = if pw.is_empty() { None } else { Some(pw.as_str()) };
                match ssh::add(&db, &user, pw_opt, days, &quota, &iplim, true) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            2 => {
                let _ = write!(
                    w,
                    "\nCREATE TRIAL SSH ACCOUNT\n________________________\nNote: Input Hanya angka saja\nContoh: 30\n"
                );
                let minutes: u32 = ask_prompt(r, w, "Input Minutes : ").parse().unwrap_or(30);
                let days = ((minutes + 1439) / 1440).max(1);
                let user = format!("trial-{}", trial_suffix().to_lowercase());
                schedule_delete(ctx, "ssh", &user, minutes);
                match ssh::add(&db, &user, None, days, "1", "1", true) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                        let _ = writeln!(w, "Dibuat Pada   : {}", date_nice());
                        let _ = writeln!(w, "Aktif Selama  : {minutes} Minutes");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            3 => {
                let user = ask_prompt(r, w, "user: ");
                let days: u32 = ask_prompt(r, w, "hari: ").parse().unwrap_or(30);
                match ssh::renew(&db, &user, days, false) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            4 => {
                let user = ask_prompt(r, w, "user: ");
                match ssh::remove(&db, &user, true) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            5 => {
                let rows = ssh_who_users(&db);
                if rows.is_empty() {
                    let _ = writeln!(w, "tidak ada sesi SSH aktif");
                }
                for (u, ip) in rows {
                    let _ = writeln!(w, "ssh        {u:<18} online dari {ip}");
                }
            }
            6 => {
                let rows = ssh::read_db(&db);
                if rows.is_empty() {
                    let _ = writeln!(w, "(kosong)");
                }
                for e in rows {
                    let _ = writeln!(w, "ssh        {:<18} exp {} quota={} iplimit={}", e.user, e.exp, e.quota, e.iplimit);
                }
            }
            7 => {
                let mut any = false;
                for e in ssh::read_db(&db) {
                    let out = std::process::Command::new("passwd").args(["-S", &e.user]).output();
                    let st = out.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
                    // field 2: L = locked, P = usable password
                    if st.split_whitespace().nth(1) == Some("L") {
                        let _ = writeln!(w, "LOCKED ssh        {:<18} exp {}", e.user, e.exp);
                        any = true;
                    }
                }
                if !any {
                    let _ = writeln!(w, "tidak ada user yang di-lock");
                }
            }
            8 => {
                let user = ask_prompt(r, w, "user: ");
                let st = std::process::Command::new("passwd").args(["-l", &user]).status();
                let _ = writeln!(w, "passwd -l {user}: {}", if st.map(|s| s.success()).unwrap_or(false) { "OK" } else { "GAGAL" });
            }
            9 => {
                let user = ask_prompt(r, w, "user: ");
                let st = std::process::Command::new("passwd").args(["-u", &user]).status();
                let _ = writeln!(w, "passwd -u {user}: {}", if st.map(|s| s.success()).unwrap_or(false) { "OK" } else { "GAGAL" });
            }
            10 => {
                let user = ask_prompt(r, w, "user: ");
                match ssh::read_db(&db).into_iter().find(|e| e.user == user) {
                    Some(e) => {
                        let _ = writeln!(w, "user   : {}", e.user);
                        let _ = writeln!(w, "pass   : {}", e.pass);
                        let _ = writeln!(w, "exp    : {}", e.exp);
                        let _ = writeln!(w, "quota  : {}", e.quota);
                        let _ = writeln!(w, "iplimit: {}", e.iplimit);
                    }
                    None => {
                        let _ = writeln!(w, "user tidak ada");
                    }
                }
            }
            11 => {
                let user = ask_prompt(r, w, "user: ");
                let lim = ask_prompt(r, w, "limit IP baru: ");
                match lim.trim().parse::<usize>() {
                    Ok(n) => {
                        let r1 = ssh_update(&db, &user, |e| e.iplimit = n.to_string());
                        let dir = ctx.db_dir.join("kyt").join("limit").join("ssh").join("ip");
                        let _ = std::fs::create_dir_all(&dir);
                        let _ = if n == 0 { std::fs::remove_file(dir.join(&user)).map(|_| ()) } else { std::fs::write(dir.join(&user), format!("{n}\n")).map(|_| ()) };
                        match r1 {
                            Ok(()) => {
                                let _ = writeln!(w, "OK limit IP ssh {user} -> {n}");
                            }
                            Err(e) => {
                                let _ = writeln!(w, "GAGAL: {e}");
                            }
                        }
                    }
                    Err(_) => {
                        let _ = writeln!(w, "GAGAL: limit harus angka");
                    }
                }
            }
            12 => {
                let user = ask_prompt(r, w, "user: ");
                let gb = ask_prompt(r, w, "quota GB baru (0=tanpa): ");
                match gb.trim().parse::<u64>() {
                    Ok(g) => {
                        let r1 = ssh_update(&db, &user, |e| e.quota = g.to_string());
                        let p = ctx.db_dir.join("ssh").join(&user);
                        if g == 0 {
                            let _ = std::fs::remove_file(&p);
                        } else {
                            let _ = std::fs::write(&p, format!("{}\n", g * 1024 * 1024 * 1024));
                        }
                        match r1 {
                            Ok(()) => {
                                let _ = writeln!(w, "OK quota ssh {user} -> {g} GB");
                            }
                            Err(e) => {
                                let _ = writeln!(w, "GAGAL: {e}");
                            }
                        }
                    }
                    Err(_) => {
                        let _ = writeln!(w, "GAGAL: quota harus angka");
                    }
                }
            }
            _ => {}
        }
        pause(r, w);
    }
}

/// Restart the live xray only when the menu is pointing at the real config.
fn restart_xray_if_live(ctx: &Ctx) {
    if ctx.cfg == Path::new("/etc/xray/config.json") {
        let _ = std::process::Command::new("systemctl").args(["restart", "xray"]).status();
    }
}

/// One dashboard iteration + dispatch. Returns Ok(true) to quit.
fn step<R: BufRead, Wr: Write>(r: &mut R, w: &mut Wr, ctx: &Ctx, ch: &str) -> std::io::Result<bool> {
    match ch {
        "q" | "Q" | "0" => return Ok(true),
        "01" | "1" => ssh_submenu(r, w, ctx),
        "02" | "2" => proto_submenu(r, w, ctx, "vmess"),
        "03" | "3" => proto_submenu(r, w, ctx, "vless"),
        "04" | "4" => proto_submenu(r, w, ctx, "trojan"),
        "05" | "5" => proto_submenu(r, w, ctx, "shadowsocks"),
        "06" | "6" => {
            let _ = writeln!(w, "SSHWS (ws.service): {}", onoff("ws"));
            let _ = writeln!(w, "(unit ws dari script asli; kalau OFF berarti ws belum terpasang)");
        }
        "07" | "7" => {
            let _ = writeln!(w, "Dropbear: {} (port 109/143)", onoff("dropbear"));
            if ask_prompt(r, w, "restart dropbear? (y/N): ").eq_ignore_ascii_case("y") {
                let out = std::process::Command::new("systemctl").args(["restart", "dropbear"]).status();
                let _ = writeln!(w, "systemctl restart dropbear -> {:?}", out.map(|s| s.code()));
            }
        }
        "08" | "8" => {
            let cur = sysinfo::read_domain(&ctx.domain_file);
            let _ = writeln!(w, "domain sekarang: {cur}");
            let d = ask_prompt(r, w, "domain baru (kosong=batal): ");
            if !d.is_empty() {
                match ops::domain_set(&ctx.domain_file, &["/etc/nginx/conf.d/xray.conf"], &d, false) {
                    Ok(chs) => {
                        for c in chs.iter().take(1) {
                            let _ = writeln!(w, "{c}");
                        }
                        let _ = writeln!(w, "apply? (y/N): ");
                        let _ = w.flush();
                        if ask(r).eq_ignore_ascii_case("y") {
                            match ops::domain_set(&ctx.domain_file, &["/etc/nginx/conf.d/xray.conf"], &d, true) {
                                Ok(_) => {
                                    let _ = writeln!(w, "domain ditulis; reload nginx + cert manual");
                                }
                                Err(e) => {
                                    let _ = writeln!(w, "GAGAL: {e}");
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
        }
        "09" | "9" => {
            if let Ok(exe) = std::env::current_exe() {
                match std::process::Command::new(exe).args(["quota", "check"]).output() {
                    Ok(o) => {
                        let _ = write!(w, "{}", String::from_utf8_lossy(&o.stdout));
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
        }
        "10" => {
            for c in crate::selftest::run() {
                let _ = writeln!(w, "{} {} {}", if c.ok { "PASS" } else { "FAIL" }, c.name, c.detail);
            }
        }
        "11" => {
            let st = if sysinfo::service_on("kyt") { "ON" } else { "OFF" };
            let _ = writeln!(w, "Bot Telegram (kyt.service): {st}");
            if ask_prompt(r, w, "jalankan `python3 -m kyt` sekarang? (y/N): ").eq_ignore_ascii_case("y") {
                match crate::pybridge::run_module("kyt", &[]) {
                    Ok(res) => {
                        let _ = write!(w, "{}", res.stdout);
                        let _ = write!(w, "{}", res.stderr);
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
        }
        "12" => {
            let log = std::fs::read_to_string("/var/log/xray/access.log").unwrap_or_default();
            let (over, _all) = limit::check(&ctx.db_dir.join("kyt/limit"), &log);
            if over.is_empty() {
                let _ = writeln!(w, "tidak ada yang lewat limit IP");
            }
            for o in over {
                let _ = writeln!(w, "OVER {} {} ({} ip > {})", o.proto, o.user, o.ips, o.limit);
            }
        }
        "13" => {
            let _ = writeln!(w, "[1] Backup  [2] Restore  [0] Kembali");
            let sub = ask_prompt(r, w, "Select : ");
            match sub.as_str() {
                "1" => match ops::backup(None, "/root") {
                    Ok((p, sz)) => {
                        let _ = writeln!(w, "backup {} ({sz} bytes)", p.display());
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                },
                "2" => {
                    let file = ask_prompt(r, w, "file backup: ");
                    if !file.is_empty() {
                        match ops::restore(Path::new(&file)) {
                            Ok(m) => {
                                let _ = writeln!(w, "{m}");
                            }
                            Err(e) => {
                                let _ = writeln!(w, "GAGAL: {e}");
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        "14" => {
            let st = bw::sample(&ctx.state_dir.join("bw.json"), &ctx.xray_bin, &ctx.api);
            let today = bw::wib_today();
            let _ = writeln!(w, "Bandwidth (xray stats, sejak {}):", st.day);
            let _ = writeln!(w, "  Today     : {}", bw::human(st.day_usage));
            let _ = writeln!(w, "  Yesterday : {}", bw::human(st.yesterday_usage(&today)));
            let _ = writeln!(w, "  Month     : {}", bw::human(st.month_usage));
            let _ = writeln!(w, "  Total     : {}", bw::human(st.total));
        }
        "15" => {
            let _ = write!(w, "{}", ops::status(&ctx.db_dir, &ctx.cfg));
            for u in ["ssh", "dropbear", "nginx", "xray", "haproxy", "ws"] {
                let _ = writeln!(w, "{:<9} {}", u, onoff(u));
            }
        }
        "16" => {
            let _ = writeln!(w, "[1] Cek (dry-run)  [2] Apply  [0] Kembali");
            let sub = ask_prompt(r, w, "Select : ");
            match sub.as_str() {
                "1" => match ops::fix_json(&ctx.cfg, false) {
                    Ok(m) => {
                        let _ = writeln!(w, "{m}");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                },
                "2" => match ops::fix_json(&ctx.cfg, true) {
                    Ok(m) => {
                        let _ = writeln!(w, "{m}");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                },
                _ => {}
            }
        }
        "17" => {
            let u = crate::used_ports();
            let free = crate::free_ports(40000, 5);
            let _ = writeln!(w, "port terpakai: {}", u.len());
            let _ = writeln!(w, "contoh port bebas: {:?}", free);
        }
        "18" => {
            let today = ops::today();
            let ex = ops::expired_xray(&ctx.db_dir, &today);
            let ssh_ex = ops::expired_ssh(&ctx.db_dir.join("ssh/.ssh.db"), &today);
            let _ = writeln!(w, "expired xray: {}  expired ssh: {}", ex.len(), ssh_ex.len());
            for e in &ex {
                let _ = writeln!(w, "  {} {}", e.proto, e.user);
            }
            for e in &ssh_ex {
                let _ = writeln!(w, "  ssh {}", e.user);
            }
            if (!ex.is_empty() || !ssh_ex.is_empty())
                && ask_prompt(r, w, "hapus yang expired? (y/N): ").eq_ignore_ascii_case("y")
            {
                match ops::purge_xray(&ctx.cfg, &ctx.db_dir, &today) {
                    Ok(done) => {
                        for d in done {
                            let _ = writeln!(w, "dihapus: {d}");
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
                for e in ssh_ex {
                    let _ = ssh::remove(&ctx.db_dir.join("ssh/.ssh.db"), &e.user, false);
                }
            }
        }
        "19" => {
            let out = std::process::Command::new("systemctl")
                .args(["is-active", "vpnctl-limit.timer"])
                .output();
            let st = out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
            let _ = writeln!(w, "autokill (vpnctl-limit.timer): {st}");
            let sub = ask_prompt(r, w, "on/off (kosong=batal): ");
            if sub == "on" || sub == "off" {
                let _ = std::process::Command::new("systemctl")
                    .args([if sub == "on" { "enable" } else { "disable" }, "--now", "vpnctl-limit.timer"])
                    .status();
                let _ = writeln!(w, "autokill: {sub}");
            }
        }
        "20" => {
            let _ = writeln!(w, "[1] Clearlog  [2] Python (kyt)  [3] Reboot  [0] Kembali");
            let sub = ask_prompt(r, w, "Select : ");
            match sub.as_str() {
                "1" => {
                    if ask_prompt(r, w, "kosongkan log? (y/N): ").eq_ignore_ascii_case("y") {
                        for m in ops::clearlog(&[
                            "/var/log/xray/access.log",
                            "/var/log/xray/error.log",
                            "/var/log/nginx/access.log",
                            "/var/log/nginx/error.log",
                        ]) {
                            let _ = writeln!(w, "{m}");
                        }
                    }
                }
                "2" => {
                    let m = ask_prompt(r, w, "module python (mis. kyt): ");
                    if !m.is_empty() {
                        match crate::pybridge::run_target(&m, &[]) {
                            Ok(res) => {
                                let _ = write!(w, "{}", res.stdout);
                            }
                            Err(e) => {
                                let _ = writeln!(w, "GAGAL: {e}");
                            }
                        }
                    }
                }
                "3" => {
                    if ask_prompt(r, w, "reboot VPS? ketik ya: ").eq_ignore_ascii_case("ya") {
                        let _ = std::process::Command::new("reboot").status();
                    }
                }
                _ => {}
            }
        }
        _ => {
            let _ = writeln!(w, "pilihan tidak dikenal");
        }
    }
    Ok(false)
}

/// Run the menu loop until `q`/`0` or EOF.
pub fn run_ctx<R: BufRead, Wr: Write>(r: &mut R, w: &mut Wr, ctx: &Ctx) -> std::io::Result<()> {
    loop {
        clear(w);
        draw(w, ctx);
        let _ = write!(w, "Select menu : ");
        let _ = w.flush();
        let ch = ask(r);
        if ch.is_empty() {
            return Ok(()); // EOF
        }
        if step(r, w, ctx, &ch)? {
            return Ok(());
        }
        pause(r, w);
    }
}

/// Backwards-compatible entry used by `main`.
pub fn run<R: BufRead, Wr: Write>(
    r: &mut R,
    w: &mut Wr,
    cfg: &Path,
    db_dir: &Path,
) -> std::io::Result<()> {
    let ctx = Ctx::live(cfg, db_dir);
    run_ctx(r, w, &ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn ctx() -> (Ctx, PathBuf) {
        let d = std::env::temp_dir().join(format!(
            "vpnctl-menu-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().subsec_nanos()
        ));
        for p in ["vless", "vmess", "trojan", "shadowsocks", "ssh", "xray", "state"] {
            std::fs::create_dir_all(d.join(p)).unwrap();
        }
        std::fs::write(
            d.join("xray/config.json"),
            r#"{"inbounds":[{"port":10001,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"ws"}},{"port":10002,"protocol":"vmess","settings":{"clients":[]},"streamSettings":{"network":"ws"}}]}"#,
        )
        .unwrap();
        std::fs::write(d.join("xray/domain"), "example.id\n").unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        std::fs::write(
            d.join("state/geo.txt"),
            format!("43.156.127.249\nISP Test\nJakarta, ID\n{now}\n"),
        )
        .unwrap();
        let c = Ctx {
            cfg: d.join("xray/config.json"),
            db_dir: d.clone(),
            state_dir: d.join("state"),
            domain_file: d.join("xray/domain"),
            xray_bin: "/nonexistent/xray".into(),
            api: "127.0.0.1:10000".into(),
            www_dir: d.join("www"),
        };
        (c, d)
    }

    #[test]
    fn dashboard_has_sections_and_menu_items() {
        let (c, d) = ctx();
        let mut r = Cursor::new("q\n".as_bytes());
        let mut out: Vec<u8> = Vec::new();
        run_ctx(&mut r, &mut out, &c).unwrap();
        let s = String::from_utf8_lossy(&out);
        for needle in [
            "RANNNXTUNELING VPN PROJECT",
            "OS         :",
            "RAM        :",
            "IP VPS     :",
            "SSH: ",
            "DROPBEAR: ",
            "NGINX: ",
            "XRAY: ",
            "HAPROXY: ",
            "[01] SSH",
            "[20] Others Settings",
            "Today:",
            "Yesterday:",
            "Select menu :",
        ] {
            assert!(s.contains(needle), "missing {needle:?} in:\n{s}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn vless_submenu_add_and_list() {
        let (c, d) = ctx();
        // 03 -> VLESS MANAGER -> [01] Create (user, uuid, days, quota, iplimit) -> [06] List Member -> x -> q
        let input = "03\n1\nbudi\n\n7\n10\n2\n\n6\n\nx\n\nq\n";
        let mut r = Cursor::new(input.as_bytes());
        let mut out: Vec<u8> = Vec::new();
        run_ctx(&mut r, &mut out, &c).unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("OK ditambah"), "{s}");
        assert!(s.contains("budi"), "{s}");
        let db = accounts::read_db(&d, "vless");
        assert_eq!(db.len(), 1);
        assert_eq!(db[0].user, "budi");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn status_and_ports_work() {
        let (c, d) = ctx();
        let mut r = Cursor::new("15\n\n17\n\nq\n".as_bytes());
        let mut out: Vec<u8> = Vec::new();
        run_ctx(&mut r, &mut out, &c).unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("port terpakai"), "{s}");
        assert!(s.contains("vless"), "{s}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn vmess_manager_trial_creates_card() {
        let (c, d) = ctx();
        // 02 -> VMESS MANAGER -> [02] Trial (hari default 1, quota default 2, limit default 2) -> x -> q
        let mut r = Cursor::new("02\n2\n30\n\nx\n\nq\n".as_bytes());
        let mut out: Vec<u8> = Vec::new();
        run_ctx(&mut r, &mut out, &c).unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("⟨Vmess Account⟩"), "{s}");
        assert!(s.contains("Input Minutes : "), "{s}");
        assert!(s.contains("Aktif Selama  : 30 Minutes"), "{s}");
        assert!(s.contains("VMESS MANAGER"), "{s}");
        assert!(s.contains("[12] Change Limit Quota"), "{s}");
        assert!(s.contains("Input x or [ Ctrl+C ] » To-Exit"), "{s}");
        let db = accounts::read_db(&d, "vmess");
        assert_eq!(db.len(), 1);
        assert!(db[0].user.starts_with("Trial-"), "{}", db[0].user);
        assert_eq!(db[0].quota, "1");
        assert_eq!(db[0].iplimit, "1");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn manager_lock_unlock_and_limits() {
        let (c, d) = ctx();
        let mut r = Cursor::new(
            "03\n1\nbudi\n\n7\n5\n1\n\n11\nbudi\n4\n\n12\nbudi\n8\n\n8\nbudi\n\n7\n\n9\nbudi\n\n6\n\nx\n\nq\n".as_bytes(),
        );
        let mut out: Vec<u8> = Vec::new();
        run_ctx(&mut r, &mut out, &c).unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("OK lock budi"), "{s}");
        assert!(s.contains("LOCKED vless"), "{s}");
        assert!(s.contains("unlock budi"), "{s}");
        assert!(s.contains("quota vless budi -> 8 GB"), "{s}");
        assert!(s.contains("limit IP vless budi -> 4"), "{s}");
        let e = &accounts::read_db(&d, "vless")[0];
        assert_eq!(e.iplimit, "4");
        assert_eq!(e.quota, "8");
        let _ = std::fs::remove_dir_all(&d);
    }
}
