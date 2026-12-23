//! IP-limit enforcement, ported from `files/limit-ip` (vmess/vless/trojan).
//!
//! The bash version greps the Xray access log for each user listed in
//! /etc/kyt/limit/<proto>/ip/<user>, counts distinct client IPs and, when the
//! count is over the limit, deletes the account from config + .db + the limit
//! file and restarts xray.  Here the deletion is reused from `accounts` and the
//! xray restart is left to the caller (`--apply` only edits files).

use crate::accounts;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const IP_PROTOS: [&str; 3] = ["vmess", "vless", "trojan"];

/// Pull the client IP out of a token like `tcp:1.2.3.4:54321` or `tcp:[::1]:443`.
pub fn ip_from_token(tok: &str) -> Option<String> {
    let after = tok.strip_prefix("tcp:").or_else(|| tok.strip_prefix("udp:"))?;
    if let Some(rest) = after.strip_prefix('[') {
        let end = rest.find(']')?;
        return Some(rest[..end].to_string());
    }
    let (ip, _port) = after.rsplit_once(':')?;
    Some(ip.to_string())
}

/// Distinct client IPs seen for `user` in an access log.
pub fn ips_for_user(log: &str, user: &str) -> BTreeSet<String> {
    let mut ips = BTreeSet::new();
    let needle = format!("email: {user}");
    let alt = format!("[{user}]");
    for line in log.lines() {
        if !(line.contains(&needle) || line.contains(&alt) || line.contains(user)) {
            continue;
        }
        // The client address is the token right after "from" (as in the
        // bash script's `cut -d' ' -f 3`); other tokens like the target host
        // would otherwise be counted as extra "IPs".
        let toks: Vec<&str> = line.split_whitespace().collect();
        for w in toks.windows(2) {
            if w[0] == "from" {
                if let Some(ip) = ip_from_token(w[1]) {
                    ips.insert(ip);
                }
            }
        }
    }
    ips
}

#[derive(Debug, Clone)]
pub struct Over {
    pub proto: String,
    pub user: String,
    pub limit: usize,
    pub ips: usize,
}

/// Check every /etc/kyt/limit/<proto>/ip/<user> file against the log.
pub fn check(limit_dir: &Path, log: &str) -> (Vec<Over>, Vec<(String, usize, usize)>) {
    let mut over = Vec::new();
    let mut all = Vec::new();
    for proto in IP_PROTOS {
        let dir = limit_dir.join(proto).join("ip");
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let user = ent.file_name().to_string_lossy().to_string();
            if user.starts_with('.') {
                continue;
            }
            let Ok(limit_txt) = fs::read_to_string(ent.path()) else { continue };
            let Ok(limit) = limit_txt.trim().parse::<usize>() else { continue };
            if limit == 0 {
                continue;
            }
            let ips = ips_for_user(log, &user).len();
            all.push((format!("{proto}:{user}"), ips, limit));
            if ips > limit {
                over.push(Over { proto: proto.to_string(), user, limit, ips });
            }
        }
    }
    (over, all)
}

/// Remove the over-limit accounts from config + db + limit file.
pub fn apply(
    cfg: &Path,
    db_dir: &Path,
    limit_dir: &Path,
    over: &[Over],
) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    for o in over {
        accounts::remove(cfg, db_dir, &o.proto, &o.user, false)?;
        let f: PathBuf = limit_dir.join(&o.proto).join("ip").join(&o.user);
        let _ = fs::remove_file(&f);
        done.push(format!("{} {} ({} ip > {})", o.proto, o.user, o.ips, o.limit));
    }
    Ok(done)
}

/// Group helper for tests / summary output.
pub fn summary(all: &[(String, usize, usize)]) -> BTreeMap<String, (usize, usize)> {
    all.iter().map(|(k, ips, lim)| (k.clone(), (*ips, *lim))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "\
2026/12/23 05:00:01 from tcp:10.0.0.1:1111 accepted tcp:example.com:443 [vless-ws >> direct] email: budi
2026/12/23 05:00:02 from tcp:10.0.0.2:2222 accepted tcp:example.com:443 [vless-ws >> direct] email: budi
2026/12/23 05:00:03 from tcp:10.0.0.1:3333 accepted tcp:example.com:443 [vless-ws >> direct] email: budi
2026/12/23 05:00:04 from tcp:10.0.0.9:4444 accepted tcp:example.com:443 [vmess >> direct] email: siti
";

    #[test]
    fn extracts_ips() {
        assert_eq!(ip_from_token("tcp:1.2.3.4:5555").as_deref(), Some("1.2.3.4"));
        assert_eq!(ip_from_token("tcp:[2001:db8::1]:443").as_deref(), Some("2001:db8::1"));
        assert_eq!(ip_from_token("from"), None);
    }

    #[test]
    fn counts_distinct_ips_per_user() {
        let ips = ips_for_user(LOG, "budi");
        assert_eq!(ips.len(), 2); // 10.0.0.1 dedup
        assert_eq!(ips_for_user(LOG, "siti").len(), 1);
        assert_eq!(ips_for_user(LOG, "nobody").len(), 0);
    }

    #[test]
    fn check_finds_over_limit() {
        let d = std::env::temp_dir().join(format!(
            "vpnctl-limit-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos()
        ));
        fs::create_dir_all(d.join("vless").join("ip")).unwrap();
        fs::write(d.join("vless/ip/budi"), "1\n").unwrap(); // limit 1, 2 ips -> over
        fs::write(d.join("vless/ip/siti"), "5\n").unwrap(); // 1 ip <= 5 -> ok
        let (over, _all) = check(&d, LOG);
        assert_eq!(over.len(), 1);
        assert_eq!(over[0].user, "budi");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn apply_removes_from_config_and_db() {
        let d = std::env::temp_dir().join(format!(
            "vpnctl-limit-apply-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos()
        ));
        fs::create_dir_all(d.join("vless/ip")).unwrap();
        fs::write(d.join("vless/ip/budi"), "1\n").unwrap();
        let cfg = d.join("config.json");
        fs::write(
            &cfg,
            r#"{"inbounds":[{"port":10001,"protocol":"vless","settings":{"clients":[{"id":"a","email":"budi"}]}}]}"#,
        )
        .unwrap();
        fs::write(d.join("vless/.vless.db"), "### budi 2027-01-01 aaa 0 0\n").unwrap();
        let over = vec![Over { proto: "vless".into(), user: "budi".into(), limit: 1, ips: 2 }];
        let done = apply(&cfg, &d, &d, &over).unwrap();
        assert!(done[0].contains("budi"));
        let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert!(v["inbounds"][0]["settings"]["clients"].as_array().unwrap().is_empty());
        assert!(!d.join("vless/ip/budi").exists());
        let _ = fs::remove_dir_all(&d);
    }
}
