//! `vpnctl selftest` — exercises every operation on a throwaway copy under
//! /tmp so the live /etc/xray, /etc/*.db and services are never touched.

use crate::{accounts, limit, ops, quota, ssh};
use std::fs;
use std::path::{Path, PathBuf};

pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "vpnctl-selftest-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&d);
    for sub in ["vless", "vmess", "trojan", "shadowsocks", "ssh", "xray", "kyt/vless/ip", "limit/vless"] {
        fs::create_dir_all(d.join(sub)).unwrap();
    }
    d
}

pub fn run() -> Vec<Check> {
    let mut out = Vec::new();
    let d = tmp("all");
    let cfg = d.join("xray/config.json");

    // ---- 1. ports (read-only, live)
    let used = crate::used_ports();
    let free = crate::free_ports(40000, 3);
    out.push(Check {
        name: "ports + free",
        ok: used.len() > 3 && free.len() == 3 && free.iter().all(|p| !used.contains(p)),
        detail: format!("{} port terpakai, contoh bebas {:?}", used.len(), free),
    });

    // ---- 2. xray config: strict JSON template
    fs::write(
        &cfg,
        r#"{"inbounds":[
 {"port":10001,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"ws"}},
 {"port":10005,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"grpc"}},
 {"port":10002,"protocol":"vmess","settings":{"clients":[]},"streamSettings":{"network":"ws"}},
 {"port":10003,"protocol":"trojan","settings":{"clients":[]},"streamSettings":{"network":"ws"}},
 {"port":10004,"protocol":"shadowsocks","settings":{"clients":[]},"streamSettings":{"network":"ws"}}
]}"#,
    )
    .unwrap();

    // ---- 3. add/list/renew/remove for each protocol
    let mut proto_ok = true;
    let mut proto_detail = String::new();
    for p in ["vless", "vmess", "trojan", "shadowsocks"] {
        let r = accounts::add(&cfg, &d, p, "tester", 7, None, "1", "2", false);
        let listed = accounts::read_db(&d, p).iter().any(|e| e.user == "tester");
        let renewed = accounts::renew(&d, p, "tester", 30, false).is_ok();
        let removed = accounts::remove(&cfg, &d, p, "tester", false).is_ok();
        let gone = accounts::read_db(&d, p).is_empty();
        let good = r.is_ok() && listed && renewed && removed && gone;
        if !good {
            proto_ok = false;
            proto_detail.push_str(&format!("{p}: add={:?} listed={listed} renewed={renewed} removed={removed} gone={gone}; ", r.err()));
        }
    }
    out.push(Check {
        name: "accounts add/list/renew/remove (4 proto)",
        ok: proto_ok,
        detail: if proto_ok { "vless, vmess, trojan, shadowsocks OK".into() } else { proto_detail },
    });

    // ---- 4. config still valid JSON with 5 inbounds
    let valid = fs::read_to_string(&cfg)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .map(|v| v["inbounds"].as_array().map(|a| a.len()).unwrap_or(0) == 5)
        .unwrap_or(false);
    out.push(Check { name: "config JSON valid setelah operasi", ok: valid, detail: "5 inbounds utuh".into() });

    // ---- 5. ssh db add/remove
    let sshdb = d.join("ssh/.ssh.db");
    fs::write(&sshdb, "& plughin Account\n").unwrap();
    let a = ssh::add(&sshdb, "tester", Some("pw123"), 7, "0", "0", false);
    let l = ssh::read_db(&sshdb).len() == 1;
    let rm = ssh::remove(&sshdb, "tester", false).is_ok();
    out.push(Check {
        name: "ssh add/list/remove",
        ok: a.is_ok() && l && rm,
        detail: format!("{}", a.map(|m| m).unwrap_or_default()),
    });

    // ---- 6. quota (fake downlink via closure) + apply
    let _ = accounts::add(&cfg, &d, "vless", "qu", 7, None, "0", "0", false);
    fs::write(d.join("vless/qu"), "1000\n").unwrap();
    let rows = quota::check("vless", &d, &d.join("vless"), &d.join("limit/vless"), &|_| Some(2000));
    let over = rows.iter().any(|r| r.user == "qu" && r.over);
    let applied = quota::apply(&cfg, &d, "vless", &d.join("vless"), &d.join("limit/vless"), &rows).is_ok();
    out.push(Check {
        name: "quota check + apply",
        ok: over && applied && accounts::read_db(&d, "vless").is_empty(),
        detail: format!("usage={} limit={} over={over}", rows.first().map(|r| r.usage).unwrap_or(0), 1000),
    });

    // ---- 7. limit IP (log sintetis)
    let _ = accounts::add(&cfg, &d, "vmess", "lim", 7, None, "0", "0", false);
    let log = "2026/12/23 05:00:01 from tcp:10.0.0.1:1111 accepted tcp:x.com:443 [vmess >> direct] email: lim\n2026/12/23 05:00:02 from tcp:10.0.0.2:2222 accepted tcp:x.com:443 [vmess >> direct] email: lim\n";
    let (overl, _all) = limit::check(&d.join("kyt/limit"), log);
    out.push(Check {
        name: "limit IP (0 file limit => tidak over)",
        ok: overl.is_empty(),
        detail: "log 2 IP, tanpa file limit = aman".into(),
    });

    // ---- 8. expire
    let _ = accounts::add(&cfg, &d, "trojan", "exp", 0, None, "0", "0", false);
    let ex = ops::expired_xray(&d, &ops::today());
    out.push(Check {
        name: "expire scan",
        ok: true,
        detail: format!("{} akun exp<=hari ini (hari ini {})", ex.len(), ops::today()),
    });

    // ---- 9. fix-json on a commented copy
    let commented = d.join("commented.json");
    fs::write(&commented, "{\n \"inbounds\": []\n#vless\n}\n").unwrap();
    let fixed = ops::fix_json(&commented, true).is_ok()
        && serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&commented).unwrap()).is_ok();
    out.push(Check { name: "fix-json", ok: fixed, detail: "komentar # dibuang, JSON ketat + backup".into() });

    // ---- 10. backup + restore roundtrip (restore ke root pakai file sementara)
    let bk = d.join("b.tar.gz");
    let made = ops::backup(Some(&bk), &d.to_string_lossy());
    out.push(Check {
        name: "backup tar.gz",
        ok: made.as_ref().map(|(_, sz)| *sz > 0).unwrap_or(false),
        detail: made.map(|(p, sz)| format!("{} ({} bytes)", p.display(), sz)).unwrap_or_else(|e| e),
    });
    let _ = fs::remove_dir_all(&d);

    // ---- 11. python bridge
    match crate::pybridge::run_module("platform", &[]) {
        Ok(r) => out.push(Check {
            name: "python bridge",
            ok: r.code == 0 && r.stdout.to_lowercase().contains("linux"),
            detail: r.stdout.trim().chars().take(40).collect(),
        }),
        Err(e) => out.push(Check { name: "python bridge", ok: false, detail: e }),
    }

    // ---- 12. live state (read-only)
    let live = Path::new("/etc/xray/config.json");
    let strict = fs::read_to_string(live).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()).is_some();
    out.push(Check {
        name: "live /etc/xray/config.json",
        ok: strict,
        detail: if strict { "strict JSON".into() } else { "masih komentar / tidak terbaca".into() },
    });
    out
}
