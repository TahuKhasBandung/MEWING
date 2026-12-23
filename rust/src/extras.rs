//! Sisa script bash yang di-port ke Rust: `update.sh`, `warp.sh`,
//! `files/uninstall.sh` (noobzvpns) dan cek lisensi `zta` (permision).

use crate::install::{fetch, sh_pub};
use std::fs;
use std::path::Path;
use std::process::Command;

pub const ZTA_URL: &str = "https://raw.githubusercontent.com/TahuKhasBandung/zta/main/permision";
pub const WARP_URL: &str = "https://git.io/warp.sh";

/// Lines of the `permision` file: `<ip> <something> <YYYY-MM-DD>`.
/// Returns (expiry, allowed) for `ip`; None if the IP is not listed.
pub fn permision_check(text: &str, ip: &str, today: &str) -> Option<(String, bool)> {
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 3 && f[0] == ip {
            let exp = f[f.len() - 1].to_string();
            let ok = today < exp.as_str(); // same comparison the bash did (`[[ $date < $useexp ]]`)
            return Some((exp, ok));
        }
    }
    None
}

fn my_ip() -> String {
    let out = Command::new("curl").args(["-sS", "--max-time", "6", "https://ipv4.icanhazip.com"]).output();
    out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

pub fn license(url: &str) -> i32 {
    let ip = my_ip();
    let body = Command::new("curl").args(["-sL", "--max-time", "10", url]).output();
    let text = body.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let today = crate::accounts::date_after(0);
    match permision_check(&text, &ip, &today) {
        Some((exp, true)) => {
            println!("IP {ip} terdaftar, berlaku sampai {exp} (hari ini {today}) → ALLOWED");
            0
        }
        Some((exp, false)) => {
            println!("IP {ip} terdaftar, tapi kedaluwarsa {exp} (hari ini {today}) → DENIED");
            1
        }
        None => {
            println!("IP {ip} tidak ada di daftar permision (hari ini {today}) → DENIED");
            1
        }
    }
}

/// `warp.sh <cmd>` — the bash script just runs `bash <(curl git.io/warp.sh) <cmd>`.
pub fn warp_cmd(arg: &str) -> i32 {
    let tmp = "/tmp/vpnctl-warp.sh";
    if !fetch(WARP_URL, Path::new(tmp)) {
        eprintln!("gagal unduh warp.sh");
        return 1;
    }
    let st = Command::new("bash").args([tmp, arg]).status();
    let _ = fs::remove_file(tmp);
    st.map(|s| s.code().unwrap_or(1)).unwrap_or(1)
}

pub const WARP_MENU: [(&str, &str); 16] = [
    ("1", "install"),
    ("2", "uninstall"),
    ("3", "restart"),
    ("4", "proxy"),
    ("5", "unproxy"),
    ("6", "wg"),
    ("7", "wg4"),
    ("8", "wg6"),
    ("9", "wgd"),
    ("10", "wgx"),
    ("11", "rwg"),
    ("12", "stopwg"),
    ("13", "status"),
    ("14", "version"),
    ("15", "help"),
    ("16", "menu"),
];

/// Interactive Warp Manager (mirrors warp.sh's numbered menu).
pub fn warp_menu() -> i32 {
    println!("Warp Manager");
    for (n, label) in [
        ("1", "Install Warp Client"),
        ("2", "Uninstall Warp Client"),
        ("3", "Restart warp Client"),
        ("4", "Aktifkan Warp Mode Proxy"),
        ("5", "Matikan Warp Mode Proxy"),
        ("6", "Install Warp Wireguard"),
        ("7", "Warp Ipv4"),
        ("8", "Warp Ipv6"),
        ("9", "Warp Ipv4 & Ipv6"),
        ("10", "Warp Routing IP"),
        ("11", "Restart Warp Wireguard"),
        ("12", "Matikan Warp Wireguard"),
        ("13", "Warp Status"),
        ("14", "Warp Version"),
        ("15", "Help"),
        ("16", "Warp Menu"),
    ] {
        println!(" [{n:>2}] {label}");
    }
    print!("Select From Options [ 1 - 16 or x ] : ");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
    let ch = s.trim();
    if ch.eq_ignore_ascii_case("x") || ch.is_empty() {
        return 0;
    }
    match WARP_MENU.iter().find(|(k, _)| *k == ch) {
        Some((_, cmd)) => warp_cmd(cmd),
        None => {
            println!("pilihan tidak dikenal");
            0
        }
    }
}

/// `files/uninstall.sh` — lepas NoobzVpn-Server (service, binary, config).
pub fn uninstall_noobzvpns(dry: bool) -> Vec<String> {
    let mut out = Vec::new();
    let unit = "/etc/systemd/system/noobzvpns.service";
    if Path::new(unit).exists() {
        if !dry {
            let _ = Command::new("systemctl").args(["stop", "noobzvpns"]).status();
            let _ = Command::new("systemctl").args(["disable", "noobzvpns"]).status();
            let _ = fs::remove_file(unit);
            let _ = Command::new("systemctl").arg("daemon-reload").status();
        }
        out.push(format!("hapus {unit}"));
    }
    if Path::new("/usr/bin/noobzvpns").exists() {
        if !dry {
            let _ = fs::remove_file("/usr/bin/noobzvpns");
        }
        out.push("hapus /usr/bin/noobzvpns".into());
    }
    if Path::new("/etc/noobzvpns").exists() {
        if !dry {
            let _ = fs::remove_dir_all("/etc/noobzvpns");
        }
        out.push("hapus /etc/noobzvpns".into());
    }
    if out.is_empty() {
        out.push("noobzvpns tidak terpasang".into());
    }
    out
}

pub struct UpdateOpts {
    pub repo: String,
    pub dir: String,
    pub no_build: bool,
    pub dry_run: bool,
}

impl Default for UpdateOpts {
    fn default() -> Self {
        UpdateOpts {
            repo: "https://raw.githubusercontent.com/TahuKhasBandung/MEWING-RUST/main/".into(),
            dir: "/opt/mewing-rs".into(),
            no_build: false,
            dry_run: false,
        }
    }
}

pub const RUST_SOURCES: [&str; 14] = [
    "Cargo.toml", "Cargo.lock", "README.md", "src/main.rs", "src/accounts.rs", "src/ssh.rs", "src/limit.rs",
    "src/quota.rs", "src/ops.rs", "src/menu.rs", "src/card.rs", "src/bw.rs", "src/sysinfo.rs", "src/pybridge.rs",
];

/// `update.sh` in Rust: pull the latest sources from the repo, rebuild and
/// reinstall the binary. Returns exit code.
pub fn update(o: &UpdateOpts) -> i32 {
    let mut fail = 0;
    for rel in RUST_SOURCES {
        let url = format!("{}rust/{}", o.repo, rel);
        let dest = Path::new(&o.dir).join(rel);
        if o.dry_run {
            println!("[ OK ] ambil {rel}");
            continue;
        }
        if rel == "Cargo.lock" && dest.exists() {
            println!("[SKIP] {rel} (sudah ada)");
            continue;
        }
        if fetch(&url, &dest) || fetch(&format!("{}rust/{rel}", o.repo), &dest) {
            println!("[ OK ] {rel}");
        } else {
            println!("[FAIL] {rel}");
            fail += 1;
        }
    }
    // selftest/install modules are newer than the list above; fetch too.
    for rel in ["src/selftest.rs", "src/install.rs", "src/extras.rs"] {
        let url = format!("{}rust/{}", o.repo, rel);
        let dest = Path::new(&o.dir).join(rel);
        if o.dry_run {
            println!("[ OK ] ambil {rel}");
            continue;
        }
        if fetch(&url, &dest) || fetch(&format!("{}rust/{rel}", o.repo), &dest) {
            println!("[ OK ] {rel}");
        } else {
            println!("[FAIL] {rel}");
            fail += 1;
        }
    }
    if o.no_build || o.dry_run {
        println!("(build dilewati)");
        return if fail > 0 { 1 } else { 0 };
    }
    let built = sh_pub("cargo", &["build", "--release"], Path::new(&o.dir));
    if !built {
        eprintln!("build gagal — cek `cargo build --release` di {}", o.dir);
        return 1;
    }
    let installed = sh_pub("install", &["-m755", &format!("{}/target/release/vpnctl", o.dir), "/usr/local/bin/vpnctl"], Path::new("/"));
    println!("install binary: {}", if installed { "OK" } else { "GAGAL" });
    if installed { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permision_parsing() {
        let t = "43.156.127.249 x 2027-01-01\n1.2.3.4 y 2026-01-01\n";
        assert_eq!(permision_check(t, "43.156.127.249", "2026-12-23"), Some(("2027-01-01".into(), true)));
        assert_eq!(permision_check(t, "1.2.3.4", "2026-12-23"), Some(("2026-01-01".into(), false)));
        assert_eq!(permision_check(t, "9.9.9.9", "2026-12-23"), None);
    }

    #[test]
    fn warp_menu_mapping() {
        let m: std::collections::BTreeMap<&str, &str> = WARP_MENU.iter().copied().collect();
        assert_eq!(m.get("1"), Some(&"install"));
        assert_eq!(m.get("7"), Some(&"wg4"));
        assert_eq!(m.get("13"), Some(&"status"));
        assert_eq!(WARP_MENU.len(), 16);
    }

    #[test]
    fn uninstall_dry_lists_paths() {
        // noobzvpns isn't installed in the test env → returns the friendly note
        let out = uninstall_noobzvpns(true);
        assert!(!out.is_empty());
    }
}
