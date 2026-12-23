//! vpnctl — Rust rewrite of the MEWING tunnel helper.
//!
//! First milestone (read-only, safe to run while services are live):
//!   * port audit that reads the kernel tables (no `ss` shelling out)
//!   * free-port suggestion that never returns a port already bound
//!   * Xray config inspector

mod accounts;
mod ssh;
mod limit;
mod quota;
mod ops;
mod menu;
mod pybridge;
mod bw;
mod card;
mod install;
mod extras;
mod sysinfo;
mod selftest;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

const PROCFS: [&str; 4] = [
    "/proc/net/tcp",
    "/proc/net/tcp6",
    "/proc/net/udp",
    "/proc/net/udp6",
];

/// A listening socket read from /proc/net/{tcp,tcp6,udp,udp6}.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sock {
    pub proto: &'static str,
    pub port: u16,
    pub addr: String,
}

fn proto_of(path: &str) -> &'static str {
    match path {
        "/proc/net/tcp" | "/proc/net/tcp6" => "tcp",
        _ => "udp",
    }
}

/// Parse one /proc/net/* table: state 0A (LISTEN) for tcp, any bound
/// socket for udp.  Port is the second half of the local_address field.
pub fn parse_proc_table(text: &str, proto: &'static str, listen_only: bool) -> Vec<Sock> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let state = cols[3];
        if listen_only && state != "0A" {
            continue;
        }
        let Some((addr_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        // 00000000 -> 0.0.0.0, 0100007F -> 127.0.0.1 (little endian)
        let addr = if proto.ends_with("6") {
            "::".to_string()
        } else if addr_hex.len() == 8 {
            let n = u32::from_str_radix(addr_hex, 16).unwrap_or(0);
            let b = n.to_le_bytes(); // /proc keeps IPv4 in host (little-endian) order
            IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])).to_string()
        } else {
            "0.0.0.0".to_string()
        };
        out.push(Sock { proto, port, addr });
    }
    out
}

/// All ports currently bound on this host (IPv4 + IPv6, TCP + UDP).
pub fn used_ports() -> BTreeSet<u16> {
    let mut set = BTreeSet::new();
    for path in PROCFS {
        let Ok(text) = fs::read_to_string(path) else { continue };
        let listen_only = path.contains("tcp");
        for s in parse_proc_table(&text, proto_of(path), listen_only) {
            set.insert(s.port);
        }
    }
    set
}

/// Listening sockets with protocol and address, sorted.
pub fn listeners() -> Vec<Sock> {
    let mut all = Vec::new();
    for path in PROCFS {
        let Ok(text) = fs::read_to_string(path) else { continue };
        let listen_only = path.contains("tcp");
        all.extend(parse_proc_table(&text, proto_of(path), listen_only));
    }
    all.sort();
    all.dedup();
    all
}

/// First `count` ports >= `from` that are not bound and not already chosen.
pub fn free_ports(from: u16, count: usize) -> Vec<u16> {
    let used = used_ports();
    let mut res = Vec::new();
    let mut p = from.max(1024);
    while res.len() < count && p < u16::MAX {
        if !used.contains(&p) {
            res.push(p);
        }
        p += 1;
    }
    res
}

/// A comment line in the MEWING xray config: `#vless`, `#vmess`, `#trojanws`...
/// They are markers the old script sed-inserts clients after, so the JSON is
/// not valid until they are removed.  Strip only whole-line comments.
pub fn strip_hash_comments(text: &str) -> String {
    text.lines()
        .filter(|l| {
            let t = l.trim();
            !(t.starts_with('#') && !t.is_empty())
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Parse the Xray config tolerating the old marker comments.
pub fn parse_xray(text: &str) -> Result<serde_json::Value, serde_json::Error> {
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(v) => Ok(v),
        Err(_) => serde_json::from_str(&strip_hash_comments(text)),
    }
}

/// Summary of each inbound: (port, protocol, network, client count).
pub fn inbound_summary(cfg: &serde_json::Value) -> Vec<(String, String, String, usize)> {
    let mut out = Vec::new();
    let Some(arr) = cfg.get("inbounds").and_then(|v| v.as_array()) else {
        return out;
    };
    for ib in arr {
        let port = ib
            .get("port")
            .map(|p| match p {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .unwrap_or_default();
        let proto = ib.get("protocol").and_then(|v| v.as_str()).unwrap_or("?").to_string();
        let net = ib
            .get("streamSettings")
            .and_then(|s| s.get("network"))
            .and_then(|v| v.as_str())
            .unwrap_or("-")
            .to_string();
        let clients = ib
            .get("settings")
            .and_then(|s| s.get("clients"))
            .and_then(|c| c.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        out.push((port, proto, net, clients));
    }
    out
}

/// Check a config file and report what is wrong with it.
pub fn xray_check(path: &Path) -> Result<(bool, String), String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let strict = serde_json::from_str::<serde_json::Value>(&text).is_ok();
    match parse_xray(&text) {
        Ok(v) => {
            let mut msg = String::new();
            msg.push_str(if strict {
                "strict JSON: VALID\n"
            } else {
                "strict JSON: INVALID (comment markers present)\n"
            });
            let ibs = inbound_summary(&v);
            msg.push_str(&format!("inbounds: {}\n", ibs.len()));
            for (port, proto, net, n) in ibs {
                msg.push_str(&format!("  port {port:<6} {proto:<8} {net:<5} clients={n}\n"));
            }
            Ok((strict, msg))
        }
        Err(e) => Err(format!("cannot parse even after stripping # comments: {e}")),
    }
}

fn usage() -> ! {
    eprintln!(
        "vpnctl {ver} — MEWING helper (Rust port)\n\n\
USAGE:\n  \
vpnctl menu                                   dashboard interaktif (auto saat login SSH)\n  \
vpnctl status                                 ringkasan akun + config\n  \
vpnctl accounts list|add|remove|renew|card    akun vless/vmess/trojan/shadowsocks\n  \
vpnctl ssh list|add|remove|renew|sessions     akun SSH (.ssh.db)\n  \
vpnctl limit check [--apply]                  cek limit IP (access.log + /etc/kyt/limit)\n  \
vpnctl quota check [--apply]                  cek kuota dari xray stats\n  \
vpnctl expire [--apply]                       hapus akun kedaluwarsa\n  \
vpnctl fix-json [--apply]                     buang komentar # dari config.json\n  \
vpnctl ports | free <from> <count>            port terpakai / saran port bebas\n  \
vpnctl backup [--to F] | restore F            backup/restore /etc config\n  \
vpnctl clearlog [--apply] | domain [D] [--apply] | autokill on|off|status\n  \
vpnctl selftest                               11 cek sandbox /tmp (live tidak disentuh)\n  \
vpnctl py <module|file.py> [args...]          jembatan python (mis. kyt)\n  \
vpnctl bot status|run                         service bot kyt (python)\n  \
vpnctl install [--domain D] [--early] [--acme] [--force] [--no-apt] [--dry-run]\n  \
vpnctl update [--dry-run] [--no-build]        tarik rust/ dari GitHub, build, install\n  \
vpnctl warp [cmd]                             Warp Manager / warp.sh\n  \
vpnctl license [--url URL]                    cek zta permision untuk IP ini\n  \
vpnctl uninstall [--dry-run]                  lepas NoobzVpn-Server\n  \
vpnctl xray check [file]                      inspeksi /etc/xray/config.json\n\n\
proto: vless | vmess | trojan | shadowsocks.  Config: /etc/xray/config.json, db dir: /etc\n",
        ver = env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2);
}

struct Flags {
    proto: Option<String>,
    user: Option<String>,
    days: Option<u32>,
    uuid: Option<String>,
    config: String,
    db_dir: String,
    dry_run: bool,
    quota: String,
    iplimit: String,
    password: Option<String>,
    system: bool,
    ssh_db: String,
    log: String,
    limit_dir: String,
    apply: bool,
    xray_bin: String,
}

fn parse_flags(args: &[String]) -> Flags {
    let mut f = Flags {
        proto: None,
        user: None,
        days: None,
        uuid: None,
        config: "/etc/xray/config.json".into(),
        db_dir: "/etc".into(),
        dry_run: false,
        quota: "0".into(),
        iplimit: "0".into(),
        password: None,
        system: false,
        ssh_db: "/etc/ssh/.ssh.db".into(),
        log: "/var/log/xray/access.log".into(),
        limit_dir: "/etc/kyt/limit".into(),
        apply: false,
        xray_bin: "xray".into(),
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--proto" => f.proto = args.get(i + 1).cloned(),
            "--user" => f.user = args.get(i + 1).cloned(),
            "--days" => f.days = args.get(i + 1).and_then(|v| v.parse().ok()),
            "--uuid" => f.uuid = args.get(i + 1).cloned(),
            "--config" => f.config = args.get(i + 1).cloned().unwrap_or_default(),
            "--db-dir" => f.db_dir = args.get(i + 1).cloned().unwrap_or_default(),
            "--dry-run" => f.dry_run = true,
            "--quota" => f.quota = args.get(i + 1).cloned().unwrap_or_else(|| "0".into()),
            "--iplimit" => f.iplimit = args.get(i + 1).cloned().unwrap_or_else(|| "0".into()),
            "--password" => f.password = args.get(i + 1).cloned(),
            "--system" => f.system = true,
            "--db" => f.ssh_db = args.get(i + 1).cloned().unwrap_or_default(),
            "--log" => f.log = args.get(i + 1).cloned().unwrap_or_default(),
            "--limit-dir" => f.limit_dir = args.get(i + 1).cloned().unwrap_or_default(),
            "--apply" => f.apply = true,
            "--xray-bin" => f.xray_bin = args.get(i + 1).cloned().unwrap_or_else(|| "xray".into()),
            _ => {}
        }
        i += 1;
    }
    f
}

fn need(v: Option<String>, name: &str) -> String {
    match v {
        Some(x) => x,
        None => {
            eprintln!("flag {name} wajib diisi");
            usage();
        }
    }
}

fn reload_xray() {
    let out = std::process::Command::new("systemctl").args(["restart", "xray"]).status();
    let ok = out.map(|s| s.success()).unwrap_or(false);
    if ok {
        println!("xray di-restart (akun baru langsung aktif)");
    } else {
        eprintln!("PERINGATAN: gagal restart xray — jalankan `systemctl restart xray` manual");
    }
}

fn accounts_cmd(args: &[String]) {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("list");
    let f = parse_flags(args);
    let db_dir = Path::new(&f.db_dir);
    match sub {
        "list" => {
            let rows = accounts::list_all(db_dir);
            if rows.is_empty() {
                println!("(kosong)");
            }
            for (proto, e) in rows {
                println!("{proto:<7} {:<16} exp {}  {}", e.user, e.exp, e.uuid);
            }
        }
        "add" => {
            let proto = need(f.proto.clone(), "--proto");
            let user = need(f.user.clone(), "--user");
            let days = f.days.unwrap_or(30);
            match accounts::add(Path::new(&f.config), db_dir, &proto, &user, days, f.uuid.as_deref(), &f.quota, &f.iplimit, f.dry_run) {
                Ok(m) => {
                    println!("{m}");
                    if !f.dry_run && !args.iter().any(|a| a == "--no-restart") {
                        reload_xray();
                    }
                    if !f.dry_run {
                        let dom_file = std::env::var("VPNCTL_DOMAIN_FILE").unwrap_or_else(|_| "/etc/xray/domain".into());
                        let www = std::env::var("VPNCTL_WWW_DIR").unwrap_or_else(|_| card::SAVE_DIR.into());
                        let host = sysinfo::read_domain(Path::new(&dom_file));
                        if !host.is_empty() {
                            let out = std::io::stdout();
                            let mut w = out.lock();
                            if let Err(e) = card::print_after_add(&mut w, db_dir, &proto, &user, &host, &www) {
                                let _ = writeln!(w, "(kartu akun gagal dibuat: {e})");
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("gagal: {e}");
                    std::process::exit(1);
                }
            }
        }
        "card" => {
            let proto = need(f.proto.clone(), "--proto");
            let user = need(f.user.clone(), "--user");
            let dom_file = std::env::var("VPNCTL_DOMAIN_FILE").unwrap_or_else(|_| "/etc/xray/domain".into());
            let www = std::env::var("VPNCTL_WWW_DIR").unwrap_or_else(|_| card::SAVE_DIR.into());
            let host = sysinfo::read_domain(Path::new(&dom_file));
            let out = std::io::stdout();
            let mut w = out.lock();
            if let Err(e) = card::print_after_add(&mut w, db_dir, &proto, &user, &host, &www) {
                eprintln!("gagal: {e}");
                std::process::exit(1);
            }
        }
        "remove" => {
            let proto = need(f.proto.clone(), "--proto");
            let user = need(f.user.clone(), "--user");
            match accounts::remove(Path::new(&f.config), db_dir, &proto, &user, f.dry_run) {
                Ok(m) => {
                    println!("{m}");
                    if !f.dry_run && !args.iter().any(|a| a == "--no-restart") {
                        reload_xray();
                    }
                }
                Err(e) => {
                    eprintln!("gagal: {e}");
                    std::process::exit(1);
                }
            }
        }
        "renew" => {
            let proto = need(f.proto.clone(), "--proto");
            let user = need(f.user.clone(), "--user");
            let days = f.days.unwrap_or(30);
            match accounts::renew(db_dir, &proto, &user, days, f.dry_run) {
                Ok(m) => println!("{m}"),
                Err(e) => {
                    eprintln!("gagal: {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => usage(),
    }
}


fn ssh_cmd(args: &[String]) {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("list");
    let f = parse_flags(args);
    let db = Path::new(&f.ssh_db);
    match sub {
        "list" => {
            let rows = ssh::read_db(db);
            if rows.is_empty() {
                println!("(kosong)");
            }
            for e in rows {
                println!("{:<16} exp {:<14} quota {} ip {}", e.user, e.exp, e.quota, e.iplimit);
            }
        }
        "add" => {
            let user = need(f.user.clone(), "--user");
            let days = f.days.unwrap_or(30);
            match ssh::add(db, &user, f.password.as_deref(), days, &f.quota, &f.iplimit, f.system && !f.dry_run) {
                Ok(m) => println!("{m}"),
                Err(e) => {
                    eprintln!("gagal: {e}");
                    std::process::exit(1);
                }
            }
        }
        "remove" => {
            let user = need(f.user.clone(), "--user");
            match ssh::remove(db, &user, f.system && !f.dry_run) {
                Ok(m) => println!("{m}"),
                Err(e) => {
                    eprintln!("gagal: {e}");
                    std::process::exit(1);
                }
            }
        }
        "renew" => {
            let user = need(f.user.clone(), "--user");
            let days = f.days.unwrap_or(30);
            match ssh::renew(db, &user, days, f.system && !f.dry_run) {
                Ok(m) => println!("{m}"),
                Err(e) => {
                    eprintln!("gagal: {e}");
                    std::process::exit(1);
                }
            }
        }
        "sessions" => {
            let log = fs::read_to_string(&f.log).unwrap_or_default();
            let alive = alive_pids();
            for s in ssh::parse_sessions(&log, &alive) {
                println!("{} - {} - {}", s.user, s.user, s.ip);
            }
        }
        "limit" => {
            let log = fs::read_to_string(&f.log).unwrap_or_default();
            let alive = alive_pids();
            let sess = ssh::parse_sessions(&log, &alive);
            let counts = ssh::sessions_by_user(&sess);
            for (u, n) in &counts {
                println!("{u:<16} sessions={n}");
            }
            let over = ssh::limit_check(&Path::new(&f.limit_dir).join("ssh"), &sess);
            if over.is_empty() {
                println!("tidak ada yang melewati limit");
                return;
            }
            for o in &over {
                println!("{}: {} login > {}  OVER", o.user, o.logins, o.limit);
            }
            if !f.apply {
                println!("(dry-run: tambah --apply untuk passwd -l + jadwal unlock 15 menit via at)");
                return;
            }
            for d in ssh::lock(&over) {
                println!("{d}");
            }
        }
        _ => usage(),
    }
}


fn limit_cmd(args: &[String]) {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("check");
    if sub != "check" {
        usage();
    }
    let f = parse_flags(args);
    let log = fs::read_to_string(&f.log).unwrap_or_default();
    let dir = Path::new(&f.limit_dir);
    let (over, all) = limit::check(dir, &log);
    for (k, ips, lim) in &all {
        println!("{k:<20} ip={ips} limit={lim}{}", if ips > lim { "  OVER" } else { "" });
    }
    if over.is_empty() {
        println!("tidak ada yang melewati limit");
        return;
    }
    if !f.apply {
        println!("(dry-run: tambah --apply untuk menghapus akun yang lewat limit)");
        return;
    }
    match limit::apply(Path::new(&f.config), Path::new(&f.db_dir), dir, &over) {
        Ok(done) => {
            for d in done {
                println!("dihapus: {d}");
            }
            println!("catatan: restart xray manual bila perlu (script bash memanggil systemctl restart xray)");
        }
        Err(e) => {
            eprintln!("gagal: {e}");
            std::process::exit(1);
        }
    }
}


fn alive_pids() -> std::collections::BTreeSet<u32> {
    let mut out = std::collections::BTreeSet::new();
    if let Ok(rd) = fs::read_dir("/proc") {
        for e in rd.flatten() {
            if let Ok(p) = e.file_name().to_string_lossy().parse::<u32>() {
                out.insert(p);
            }
        }
    }
    out
}

fn quota_cmd(args: &[String]) {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("check");
    if sub != "check" {
        usage();
    }
    let f = parse_flags(args);
    let proton = f.proto.clone().unwrap_or_else(|| "all".into());
    let protos: Vec<&str> = if proton == "all" {
        vec!["vmess", "vless", "trojan"]
    } else {
        vec![Box::leak(proton.clone().into_boxed_str()) as &str]
    };
    let xray = f.xray_bin.clone();
    let run = move |name: &str| -> Option<u64> {
        let out = std::process::Command::new(&xray)
            .args(["api", "stats", "--server=127.0.0.1:10000", "-name", name])
            .output()
            .ok()?;
        let txt = String::from_utf8_lossy(&out.stdout).to_string();
        let v = quota::parse_stat(&txt)?;
        let _ = std::process::Command::new(&xray)
            .args(["api", "stats", "--server=127.0.0.1:10000", "-name", name, "-reset"])
            .output();
        Some(v)
    };
    let db_dir = Path::new(&f.db_dir);
    let any = {
        let mut found = false;
        for p in &protos {
            let rows = quota::check(p, db_dir, &db_dir.join(p), &db_dir.join("limit").join(p), &run);
            for r in &rows {
                println!(
                    "{p:<7} {:<16} usage={} limit={} {}",
                    r.user,
                    quota::human(r.usage),
                    quota::human(r.limit),
                    if r.over { "OVER" } else { "ok" }
                );
                if r.over {
                    found = true;
                }
            }
            if f.apply && !rows.is_empty() {
                match quota::apply(Path::new(&f.config), db_dir, p, &db_dir.join(p), &db_dir.join("limit").join(p), &rows) {
                    Ok(done) => {
                        for d in done {
                            println!("dihapus: {d}");
                        }
                    }
                    Err(e) => {
                        eprintln!("gagal: {e}");
                        std::process::exit(1);
                    }
                }
            }
        }
        found
    };
    if !any {
        println!("tidak ada user yang melewati kuota");
    } else if !f.apply {
        println!("(dry-run: tambah --apply untuk menghapus akun yang melewati kuota)");
    }
}


fn expire_cmd(args: &[String]) {
    let f = parse_flags(args);
    let db_dir = Path::new(&f.db_dir);
    let today = ops::today();
    let ex = ops::expired_xray(db_dir, &today);
    for e in &ex {
        println!("xray expired: {} {} (exp {})", e.proto, e.user, e.exp);
    }
    let ssh_ex = ops::expired_ssh(&db_dir.join("ssh/.ssh.db"), &today);
    for e in &ssh_ex {
        println!("ssh expired:  {} (exp {})", e.user, e.exp);
    }
    if ex.is_empty() && ssh_ex.is_empty() {
        println!("tidak ada akun kedaluwarsa (hari ini {today})");
        return;
    }
    if !f.apply {
        println!("(dry-run: tambah --apply untuk menghapus)");
        return;
    }
    match ops::purge_xray(Path::new(&f.config), db_dir, &today) {
        Ok(done) => {
            for d in done {
                println!("dihapus xray: {d}");
            }
        }
        Err(e) => eprintln!("xray purge: {e}"),
    }
    for e in &ssh_ex {
        match ssh::remove(&db_dir.join("ssh/.ssh.db"), &e.user, f.system) {
            Ok(m) => println!("{m}"),
            Err(err) => eprintln!("ssh: {err}"),
        }
    }
    println!("catatan: restart xray manual bila perlu");
}

fn status_cmd(args: &[String]) {
    let f = parse_flags(args);
    print!("{}", ops::status(Path::new(&f.db_dir), Path::new(&f.config)));
}


fn util_cmd(cmd: &str, args: &[String]) {
    let f = parse_flags(args);
    match cmd {
        "backup" => {
            let to = args.iter().position(|a| a == "--to").and_then(|i| args.get(i + 1)).map(|s| s.as_str());
            match ops::backup(to.map(Path::new), "/root") {
                Ok((p, sz)) => println!("backup {} ({} bytes)", p.display(), sz),
                Err(e) => {
                    eprintln!("gagal: {e}");
                    std::process::exit(1);
                }
            }
        }
        "restore" => {
            let Some(file) = args.iter().find(|a| !a.starts_with("--")) else {
                eprintln!("pakai: vpnctl restore <file.tar.gz>");
                std::process::exit(2);
            };
            match ops::restore(Path::new(file)) {
                Ok(m) => println!("{m}"),
                Err(e) => {
                    eprintln!("gagal: {e}");
                    std::process::exit(1);
                }
            }
        }
        "clearlog" => {
            let files = ["/var/log/xray/access.log", "/var/log/xray/error.log",
                         "/var/log/nginx/access.log", "/var/log/nginx/error.log"];
            if f.apply {
                for m in ops::clearlog(&files) {
                    println!("{m}");
                }
            } else {
                for x in files {
                    if Path::new(x).exists() {
                        let sz = fs::metadata(x).map(|m| m.len()).unwrap_or(0);
                        println!("{x} ({sz} bytes)");
                    }
                }
                println!("(dry-run: tambah --apply untuk mengosongkan)");
            }
        }
        "domain" => {
            let dom_file = Path::new("/etc/xray/domain");
            let cur = ops::domain_get(dom_file);
            let newd = args.iter().find(|a| !a.starts_with("--") && !a.starts_with('/') && a.contains('.')).cloned();
            match newd {
                None => println!("domain aktif: {cur}"),
                Some(d) => match ops::domain_set(dom_file, &["/etc/nginx/conf.d/xray.conf"], &d, f.apply) {
                    Ok(ch) => {
                        for c in ch {
                            println!("{c}");
                        }
                        if !f.apply {
                            println!("(dry-run: tambah --apply untuk menulis)");
                        } else {
                            println!("catatan: nginx -t lalu systemctl reload nginx; cert domain baru belum dibuat");
                        }
                    }
                    Err(e) => {
                        eprintln!("gagal: {e}");
                        std::process::exit(1);
                    }
                },
            }
        }
        "autokill" => {
            let sub = args.iter().find(|a| matches!(a.as_str(), "on" | "off" | "status")).cloned().unwrap_or_else(|| "status".into());
            let unit = "vpnctl-limit.timer";
            if sub == "status" {
                let out = std::process::Command::new("systemctl").args(["is-active", unit]).output();
                println!("{unit}: {}", out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default());
                return;
            }
            let action = if sub == "on" { "enable" } else { "disable" };
            let _ = std::process::Command::new("systemctl").args([action, "--now", unit]).status();
            println!("{unit}: {sub}");
        }
        _ => usage(),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    match args[0].as_str() {
        "ports" => {
            let all = listeners();
            let mut by_port: BTreeMap<u16, Vec<&Sock>> = BTreeMap::new();
            for s in &all {
                by_port.entry(s.port).or_default().push(s);
            }
            let mut out = String::new();
            for (port, socks) in by_port {
                let d: BTreeSet<String> =
                    socks.iter().map(|s| format!("{}/{}@{}", s.proto, port, s.addr)).collect();
                out.push_str(&format!("{port}\t{}\n", d.into_iter().collect::<Vec<_>>().join(" ")));
            }
            let _ = std::io::stdout().write_all(out.as_bytes()); // ignore EPIPE (piped to head)
        }
        "free" => {
            if args.len() < 3 {
                usage();
            }
            let from: u16 = args[1].parse().unwrap_or(1024);
            let count: usize = args[2].parse().unwrap_or(3);
            let out: String = free_ports(from, count).iter().map(|p| format!("{p}\n")).collect();
            let _ = std::io::stdout().write_all(out.as_bytes());
        }
        "xray" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("check");
            if sub != "check" {
                usage();
            }
            let path = args
                .get(2)
                .cloned()
                .unwrap_or_else(|| "/etc/xray/config.json".to_string());
            match xray_check(Path::new(&path)) {
                Ok((_strict, msg)) => {
                    print!("{msg}");
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        "accounts" => accounts_cmd(&args[1..]),
        "ssh" => ssh_cmd(&args[1..]),
        "limit" => limit_cmd(&args[1..]),
        "quota" => quota_cmd(&args[1..]),
        "expire" => expire_cmd(&args[1..]),
        "backup" | "restore" | "clearlog" | "domain" | "autokill" => util_cmd(&args[0], &args[1..]),
        "update" => {
            let mut o = extras::UpdateOpts::default();
            let a = &args[1..];
            for (i, x) in a.iter().enumerate() {
                match x.as_str() {
                    "--repo" => o.repo = a.get(i + 1).cloned().unwrap_or_else(|| install::DEFAULT_REPO.into()),
                    "--dir" => o.dir = a.get(i + 1).cloned().unwrap_or_else(|| "/opt/mewing-rs".into()),
                    "--no-build" => o.no_build = true,
                    "--dry-run" => o.dry_run = true,
                    _ => {}
                }
            }
            std::process::exit(extras::update(&o));
        }
        "warp" => {
            let code = match args.get(1).map(|s| s.as_str()) {
                None => extras::warp_menu(),
                Some(c) => {
                    let mapped = extras::WARP_MENU
                        .iter()
                        .find(|(k, _)| *k == c)
                        .map(|(_, cmd)| *cmd)
                        .unwrap_or(c);
                    extras::warp_cmd(mapped)
                }
            };
            std::process::exit(code);
        }
        "license" => {
            let url = args
                .iter()
                .position(|a| a == "--url")
                .and_then(|i| args.get(i + 1))
                .cloned()
                .unwrap_or_else(|| extras::ZTA_URL.to_string());
            std::process::exit(extras::license(&url));
        }
        "uninstall" => {
            let dry = args.iter().any(|a| a == "--dry-run");
            for m in extras::uninstall_noobzvpns(dry) {
                println!("{m}");
            }
            if dry {
                println!("(dry-run: tidak ada yang dihapus)");
            }
        }
        "install" => {
            let mut o = install::Opts::default();
            let a = &args[1..];
            for (i, x) in a.iter().enumerate() {
                match x.as_str() {
                    "--domain" => o.domain = a.get(i + 1).cloned(),
                    "--no-apt" => o.no_apt = true,
                    "--acme" => o.acme = true,
                    "--force" => o.force = true,
                    "--dry-run" => o.dry_run = true,
                    "--early" => o.early = true,
                    "--repo" => o.repo = a.get(i + 1).cloned().unwrap_or_else(|| install::DEFAULT_REPO.into()),
                    _ => {}
                }
            }
            install::run(&o);
        }
        "selftest" => {
            let mut fail = 0;
            let checks = selftest::run();
            let total = checks.len();
            for c in checks {
                println!("{} {:<45} {}", if c.ok { "PASS" } else { "FAIL" }, c.name, c.detail);
                if !c.ok {
                    fail += 1;
                }
            }
            println!("\n{} check, {} gagal", total, fail);
            if fail > 0 {
                std::process::exit(1);
            }
        }
        "py" => {
            let Some(target) = args.get(1) else {
                eprintln!("pakai: vpnctl py <module|file.py> [args...]");
                std::process::exit(2);
            };
            let rest: Vec<String> = args[2..].to_vec();
            match pybridge::run_target(target, &rest) {
                Ok(r) => {
                    print!("{}", r.stdout);
                    eprint!("{}", r.stderr);
                    std::process::exit(r.code);
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        "bot" => {
            // small pass-through to the legacy Python bot service (kyt)
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
            if sub == "status" {
                let out = std::process::Command::new("systemctl").args(["is-active", "kyt"]).output();
                println!("kyt.service: {}", out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default());
            } else if sub == "run" {
                match pybridge::run_module("kyt", &[]) {
                    Ok(r) => {
                        print!("{}", r.stdout);
                        eprint!("{}", r.stderr);
                        std::process::exit(r.code);
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        std::process::exit(1);
                    }
                }
            } else {
                println!("pakai: vpnctl bot status|run");
            }
        }
        "status" => status_cmd(&args[1..]),
        "menu" => {
            let f = parse_flags(&args[1..]);
            let stdin = std::io::stdin();
            let mut r = stdin.lock();
            let stdout = std::io::stdout();
            let mut w = stdout.lock();
            if let Err(e) = menu::run(&mut r, &mut w, Path::new(&f.config), Path::new(&f.db_dir)) {
                eprintln!("menu: {e}");
                std::process::exit(1);
            }
        }
        "fix-json" => {
            let f = parse_flags(&args[1..]);
            match ops::fix_json(Path::new(&f.config), f.apply) {
                Ok(m) => println!("{m}"),
                Err(e) => {
                    eprintln!("gagal: {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => usage(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TBL: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
  0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 25123 1 0000000000000000 100 0 0 10 0\n\
  1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 25124 1 0000000000000000 100 0 0 10 0\n\
  2: 0100007F:0BB8 0100007F:0CEA 01 00000000:00000000 00:00000000 00000000     0        0 25125 1 0000000000000000 100 0 0 10 0\n";

    #[test]
    fn parses_listen_ports_only() {
        let socks = parse_proc_table(TBL, "tcp", true);
        let ports: Vec<u16> = socks.iter().map(|s| s.port).collect();
        assert_eq!(ports, vec![3306, 80]); // ESTABLISHED 3000 excluded
        assert_eq!(socks[0].addr, "127.0.0.1");
        assert_eq!(socks[1].addr, "0.0.0.0");
    }

    #[test]
    fn strips_marker_comments_and_parses() {
        let raw = "{\n \"inbounds\": [\n  {\n   \"port\": 10001,\n   \"protocol\": \"vless\",\n   \"settings\": {\"clients\": []}\n#vless\n  }\n ]\n}";
        assert!(serde_json::from_str::<serde_json::Value>(raw).is_err());
        let v = parse_xray(raw).unwrap();
        let s = inbound_summary(&v);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0, "10001");
        assert_eq!(s[0].1, "vless");
    }

    #[test]
    fn free_ports_skip_bound() {
        let fp: Vec<u16> = free_ports(10001, 5);
        let used = used_ports();
        assert_eq!(fp.len(), 5);
        assert!(fp.iter().all(|p| !used.contains(p)));
    }
}
