//! Downlink quota enforcement, ported from `/etc/xray/limit.{vmess,vless,trojan}`.
//!
//! Bash flow per user (loop every 30 s):
//!   down  = xray api stats --server=127.0.0.1:10000 -name "user>>>U>>>traffic>>>downlink"
//!   total = /etc/limit/<proto>/U  +  down          (then `-reset` the counter)
//!   limit = /etc/<proto>/U                         (bytes written by menu/add*)
//!   total > limit  -> remove user from config + .db + quota files, restart xray
//!
//! The Xray call is injected as a closure so this can be unit-tested without a
//! running Xray.

use crate::accounts;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub user: String,
    pub usage: u64,
    pub limit: u64,
    pub over: bool,
}

/// Extract the number from `xray api stats` output, e.g.
///   stat: { name: "user>>>u>>>traffic>>>downlink", value: 1234 }
///   ... grep -w value | awk '{print $2}' | cut -d '"' -f2  (bash)
pub fn parse_stat(out: &str) -> Option<u64> {
    for line in out.lines() {
        if !line.contains("value") {
            continue;
        }
        // take the last integer on the line; bash took the quoted part
        let cleaned: String = line
            .chars()
            .map(|c| if c.is_ascii_digit() { c } else { ' ' })
            .collect();
        if let Some(n) = cleaned.split_whitespace().filter_map(|t| t.parse::<u64>().ok()).last() {
            return Some(n);
        }
    }
    None
}

/// Per protocol: for each user in .db, accumulate downlink and compare with limit.
/// `downlink` returns the current downlink counter for a stats name.
pub fn check(
    proto: &str,
    db_dir: &Path,
    quota_dir: &Path,  // /etc/<proto>   (file <user> = limit in bytes)
    counter_dir: &Path, // /etc/limit/<proto>  (file <user> = accumulated usage)
    downlink: &dyn Fn(&str) -> Option<u64>,
) -> Vec<Row> {
    let _ = fs::create_dir_all(counter_dir);
    let mut rows = Vec::new();
    for e in accounts::read_db(db_dir, proto) {
        let name = format!("user>>>{}>>>traffic>>>downlink", e.user);
        let Some(down) = downlink(&name) else { continue };
        let counter = counter_dir.join(&e.user);
        let prev: u64 = fs::read_to_string(&counter).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0);
        let total = prev + down;
        let _ = fs::write(&counter, format!("{total}\n"));
        let limit_file = quota_dir.join(&e.user);
        let limit: u64 = fs::read_to_string(&limit_file).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0);
        if limit == 0 {
            continue; // no quota set (bash: file absent / empty means unlimited)
        }
        rows.push(Row { user: e.user, usage: total, limit, over: total > limit });
    }
    rows
}

/// Remove over-quota users from config + .db + quota/counter files.
pub fn apply(
    cfg: &Path,
    db_dir: &Path,
    proto: &str,
    quota_dir: &Path,
    counter_dir: &Path,
    rows: &[Row],
) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    for r in rows.iter().filter(|r| r.over) {
        accounts::remove(cfg, db_dir, proto, &r.user, false)?;
        let _ = fs::remove_file(quota_dir.join(&r.user));
        let _ = fs::remove_file(counter_dir.join(&r.user));
        done.push(format!("{proto} {} ({} > {} bytes)", r.user, r.usage, r.limit));
    }
    Ok(done)
}

/// Human size like the bash `con()` helper (B, KB, MB, GB, TB).
pub fn human(bytes: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.2} {}", units[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "vpnctl-quota-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().subsec_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn parses_stat_output() {
        assert_eq!(parse_stat(r#"stat: { name: "user>>>budi>>>traffic>>>downlink", value: 1234 }"#), Some(1234));
        assert_eq!(parse_stat("stat: {name: \"x\", value:\"55\"}"), Some(55));
        assert_eq!(parse_stat("failed"), None);
    }

    #[test]
    fn accumulates_usage_and_flags_over() {
        let d = tmpdir("acc");
        fs::create_dir_all(d.join("vless")).unwrap();
        fs::create_dir_all(d.join("limit")).unwrap();
        fs::write(d.join("vless/.vless.db"), "### budi 2027-01-01 u1 10 0\n### siti 2027-01-01 u2 0 0\n").unwrap();
        fs::write(d.join("vless/budi"), "1000\n").unwrap();   // quota 1000 bytes
        fs::write(d.join("vless/siti"), "0\n").unwrap();      // unlimited
        fs::write(d.join("limit/budi"), "300\n").unwrap();    // previous 300 bytes
        let f = |name: &str| -> Option<u64> {
            if name.contains("budi") { Some(800) } else { Some(50) }
        };
        let rows = check("vless", &d, &d.join("vless"), &d.join("limit"), &f);
        // budi: 300 + 800 = 1100 > 1000 -> over ; siti unlimited -> skipped
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!((r.user.as_str(), r.usage, r.limit, r.over), ("budi", 1100, 1000, true));
        assert_eq!(fs::read_to_string(d.join("limit/budi")).unwrap().trim(), "1100");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn apply_removes_over_users() {
        let d = tmpdir("apply");
        fs::create_dir_all(d.join("vless")).unwrap();
        fs::create_dir_all(d.join("limit")).unwrap();
        let cfg = d.join("config.json");
        fs::write(&cfg, r#"{"inbounds":[{"port":10001,"protocol":"vless","settings":{"clients":[{"id":"a","email":"budi"},{"id":"b","email":"siti"}]}}]}"#).unwrap();
        fs::write(d.join("vless/.vless.db"), "### budi 2027-01-01 u1 0 0\n### siti 2027-01-01 u2 0 0\n").unwrap();
        let rows = vec![Row { user: "budi".into(), usage: 2000, limit: 1000, over: true },
                        Row { user: "siti".into(), usage: 10, limit: 1000, over: false }];
        let done = apply(&cfg, &d, "vless", &d.join("vless"), &d.join("limit"), &rows).unwrap();
        assert_eq!(done.len(), 1);
        let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        let names: Vec<&str> = v["inbounds"][0]["settings"]["clients"].as_array().unwrap().iter()
            .map(|c| c["email"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["siti"]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn human_units() {
        assert_eq!(human(512), "512 B");
        assert_eq!(human(1024), "1.00 KB");
        assert_eq!(human(1024 * 1024), "1.00 MB");
    }
}
