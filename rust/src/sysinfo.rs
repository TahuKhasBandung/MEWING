//! System facts for the dashboard header (all read from /proc, /etc or a
//! cached file — no heavy calls on every menu redraw).

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn os_name() -> String {
    fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("PRETTY_NAME="))
                .map(|l| l.trim_start_matches("PRETTY_NAME=").trim_matches('"').to_string())
        })
        .unwrap_or_else(|| "Linux".into())
}

pub fn ram_total_mb() -> u64 {
    fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| {
            t.lines().find(|l| l.starts_with("MemTotal:")).and_then(|l| {
                l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok())
            })
        })
        .map(|kb| kb / 1024)
        .unwrap_or(0)
}

fn cpu_ticks() -> Option<(u64, u64)> {
    let t = fs::read_to_string("/proc/stat").ok()?;
    let line = t.lines().next()?.to_string();
    let nums: Vec<u64> = line.split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
    if nums.len() < 4 {
        return None;
    }
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
    Some((nums.iter().sum(), idle))
}

/// Busy CPU % sampled over ~200 ms.
pub fn cpu_percent() -> f32 {
    let Some((t1, i1)) = cpu_ticks() else { return 0.0 };
    std::thread::sleep(std::time::Duration::from_millis(200));
    let Some((t2, i2)) = cpu_ticks() else { return 0.0 };
    let dt = t2.saturating_sub(t1);
    if dt == 0 {
        return 0.0;
    }
    let busy = dt.saturating_sub(i2.saturating_sub(i1));
    (busy as f32 * 100.0 / dt as f32 * 10.0).round() / 10.0
}

pub fn uptime_human() -> String {
    let secs = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|t| t.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
        .unwrap_or(0.0) as u64;
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 {
        format!("{d} days, {h} hours, {m} minutes")
    } else {
        format!("{h} hours, {m} minutes")
    }
}

pub fn wib_time() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let w = secs + 7 * 3600;
    format!("{:02}:{:02}:{:02} WIB", (w / 3600) % 24, (w / 60) % 60, w % 60)
}

pub fn nameserver() -> String {
    fs::read_to_string("/etc/resolv.conf")
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.trim_start().starts_with("nameserver"))
                .and_then(|l| l.split_whitespace().nth(1).map(|s| s.to_string()))
        })
        .unwrap_or_else(|| "unknown".into())
}

pub fn read_domain(domain_file: &Path) -> String {
    fs::read_to_string(domain_file)
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

/// Cached public IP + geo/ISP (refreshed at most once a day in /var/lib/vpnctl).
pub struct Geo {
    pub ip: String,
    pub isp: String,
    pub city: String,
}

pub fn geo(cache_dir: &Path) -> Geo {
    let cache = cache_dir.join("geo.txt");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    if let Ok(t) = fs::read_to_string(&cache) {
        let parts: Vec<&str> = t.lines().collect();
        if parts.len() >= 4 {
            if let Ok(ts) = parts[3].parse::<u64>() {
                if now.saturating_sub(ts) < 86400 {
                    return Geo {
                        ip: parts[0].to_string(),
                        isp: parts[1].to_string(),
                        city: parts[2].to_string(),
                    };
                }
            }
        }
    }
    let mut g = Geo { ip: "unknown".into(), isp: "unknown".into(), city: "unknown".into() };
    if let Ok(out) = Command::new("curl").args(["-s", "--max-time", "4", "https://ipinfo.io/json"]).output() {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
            let f = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("unknown").to_string();
            g.ip = f("ip");
            let org = f("org");
            // "AS132203 Tencent Building..." -> "Tencent Building..."
            g.isp = org.split_once(' ').map(|(_asn, rest)| rest.to_string()).unwrap_or(org);
            let city = f("city");
            let country = f("country");
            g.city = format!("{city}, {country}");
        }
    }
    let _ = fs::create_dir_all(cache_dir);
    let _ = fs::write(&cache, format!("{}\n{}\n{}\n{}\n", g.ip, g.isp, g.city, now));
    g
}

/// "ON"/"OFF" for a systemd unit (missing unit counts as OFF).
pub fn service_on(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", unit])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
        .unwrap_or(false)
}


/// Days until the certificate in `crt` expires (None kalau file tidak ada / gagal parse).
pub fn cert_days_left(crt: &Path) -> Option<i64> {
    let out = Command::new("openssl")
        .args(["x509", "-enddate", "-noout", "-in", &crt.to_string_lossy()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let txt = String::from_utf8_lossy(&out.stdout).to_string();
    let end = txt.trim().strip_prefix("notAfter=")?.to_string();
    let secs = Command::new("date").args(["-d", &end, "+%s"]).output().ok()?;
    let ts: i64 = String::from_utf8_lossy(&secs.stdout).trim().parse().ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    Some((ts - now) / 86400)
}
