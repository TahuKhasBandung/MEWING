//! Expiry cleanup (`menu/delexp`), config repair and a status summary.

use crate::accounts::{self, PROTOS};
use crate::{strip_hash_comments, parse_xray};
use crate::ssh;
use std::fs;
use std::path::{Path, PathBuf};

/// Today's date as YYYY-MM-DD (UTC, same clock the expiry writer uses).
pub fn today() -> String {
    accounts::date_after(0)
}

/// Convert the bash-formatted SSH expiry "30 Dec, 2026" into "2026-12-30".
pub fn ssh_exp_to_iso(exp: &str) -> Option<String> {
    let t = exp.trim().trim_matches('"');
    let mut it = t.split_whitespace();
    let d = it.next()?.trim_end_matches(',');
    let mon = it.next()?.trim_end_matches(',');
    let y = it.next()?;
    let mm = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| m.eq_ignore_ascii_case(mon))? + 1;
    Some(format!("{y:0>4}-{mm:02}-{:0>2}", d))
}

#[derive(Debug, Clone)]
pub struct Expired {
    pub proto: String,
    pub user: String,
    pub exp: String,
}

/// Accounts in .db files whose exp is before today.
pub fn expired_xray(db_dir: &Path, today: &str) -> Vec<Expired> {
    let mut out = Vec::new();
    for p in PROTOS {
        for e in accounts::read_db(db_dir, p) {
            if e.exp.as_str() < today {
                out.push(Expired { proto: p.to_string(), user: e.user, exp: e.exp });
            }
        }
    }
    out
}

/// Remove expired accounts from config + db (and their limit/ quota files).
pub fn purge_xray(cfg: &Path, db_dir: &Path, today: &str) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    for e in expired_xray(db_dir, today) {
        // a stale db row should not block the purge when the config entry is gone
        let _ = accounts::remove(cfg, db_dir, &e.proto, &e.user, false);
        let _ = fs::remove_file(db_dir.join("kyt").join("limit").join(&e.proto).join("ip").join(&e.user));
        done.push(format!("{} {}", e.proto, e.user));
    }
    Ok(done)
}

/// SSH rows whose expiry date has passed.
pub fn expired_ssh(db_path: &Path, today: &str) -> Vec<ssh::SshEntry> {
    ssh::read_db(db_path)
        .into_iter()
        .filter(|e| ssh_exp_to_iso(&e.exp).map(|iso| iso.as_str() < today).unwrap_or(false))
        .collect()
}

/// Rewrite the Xray config as strict JSON (drop `#` marker comments), backup first.
pub fn fix_json(cfg: &Path, apply: bool) -> Result<String, String> {
    let text = fs::read_to_string(cfg).map_err(|e| e.to_string())?;
    let strict = serde_json::from_str::<serde_json::Value>(&text).is_ok();
    let stripped = strip_hash_comments(&text);
    let v = parse_xray(&text).map_err(|e| format!("masih tidak valid setelah komentar dibuang: {e}"))?;
    let inbounds = v.get("inbounds").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0);
    let pretty = serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?;
    if !apply {
        return Ok(format!(
            "strict={strict} inbounds={inbounds} bytes {} -> {} (dry-run, tambah --apply untuk menulis)",
            text.len(),
            pretty.len()
        ));
    }
    if !strict {
        let b = cfg.with_extension(format!(
            "bak-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        ));
        fs::copy(cfg, &b).map_err(|e| e.to_string())?;
        accounts::atomic_write(cfg, pretty.as_bytes()).map_err(|e| e.to_string())?;
        return Ok(format!("ditulis JSON ketat: inbounds={inbounds}, backup={}", b.display()));
    }
    let _ = stripped;
    Ok(format!("sudah strict JSON; tidak ditulis (inbounds={inbounds})"))
}

/// What is on this box right now (accounts per protocol, expired, key ports).
pub fn status(db_dir: &Path, cfg: &Path) -> String {
    let mut s = String::new();
    let today = today();
    s.push_str(&format!("date: {today}\n"));
    for p in PROTOS {
        let n = accounts::read_db(db_dir, p).len();
        let ex = expired_xray(db_dir, &today).iter().filter(|e| e.proto == p).count();
        s.push_str(&format!("{p:<11} accounts={n} expired={ex}\n"));
    }
    let sshdb = db_dir.join("ssh/.ssh.db");
    let ssh_rows = ssh::read_db(&sshdb);
    let ssh_ex = ssh_rows
        .iter()
        .filter(|e| ssh_exp_to_iso(&e.exp).map(|i| i.as_str() < today.as_str()).unwrap_or(false))
        .count();
    s.push_str(&format!("ssh         accounts={} expired={ssh_ex}\n", ssh_rows.len()));
    match fs::read_to_string(cfg) {
        Ok(t) => {
            let strict = serde_json::from_str::<serde_json::Value>(&t).is_ok();
            s.push_str(&format!("xray config: {cfg:?} strict_json={strict}\n"));
        }
        Err(e) => s.push_str(&format!("xray config: tidak terbaca ({e})\n")),
    }
    let ports = crate::used_ports();
    s.push_str(&format!("ports in use: {} (cek `vpnctl ports`)\n", ports.len()));
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "vpnctl-ops-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().subsec_nanos()
        ));
        fs::create_dir_all(d.join("vless")).unwrap();
        fs::create_dir_all(d.join("vmess")).unwrap();
        fs::create_dir_all(d.join("trojan")).unwrap();
        fs::create_dir_all(d.join("shadowsocks")).unwrap();
        fs::create_dir_all(d.join("ssh")).unwrap();
        d
    }

    const CFG: &str = r#"{"inbounds":[{"port":10001,"protocol":"vless","settings":{"clients":[{"id":"a","email":"old"},{"id":"b","email":"new"}]},"streamSettings":{"network":"ws"}}]}"#;

    #[test]
    fn ssh_date_conversion() {
        assert_eq!(ssh_exp_to_iso("\"30 Dec, 2026\"").as_deref(), Some("2026-12-30"));
        assert_eq!(ssh_exp_to_iso("07 Jan, 2027").as_deref(), Some("2027-01-07"));
        assert_eq!(ssh_exp_to_iso("garbage"), None);
    }

    #[test]
    fn finds_and_purges_expired() {
        let d = tmpdir("exp");
        let cfg = d.join("config.json");
        fs::write(&cfg, CFG).unwrap();
        fs::write(d.join("vless/.vless.db"), "### old 2020-01-01 a 0 0\n### new 2099-01-01 b 0 0\n").unwrap();
        let ex = expired_xray(&d, &today());
        assert_eq!(ex.len(), 1);
        assert_eq!(ex[0].user, "old");
        purge_xray(&cfg, &d, &today()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        let names: Vec<&str> = v["inbounds"][0]["settings"]["clients"].as_array().unwrap().iter()
            .map(|c| c["email"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["new"]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn ssh_expiry_filter() {
        let d = tmpdir("sx");
        let db = d.join("ssh/.ssh.db");
        fs::write(&db, "& plughin Account\n#ssh# a p 0 0 \"01 Jan, 2020\"\n#ssh# b p 0 0 \"01 Jan, 2099\"\n").unwrap();
        let ex = expired_ssh(&db, &today());
        assert_eq!(ex.len(), 1);
        assert_eq!(ex[0].user, "a");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn fix_json_writes_strict_with_backup() {
        let d = tmpdir("fix");
        let cfg = d.join("config.json");
        fs::write(&cfg, "{\n \"inbounds\": [\n  {\"port\": 10001, \"protocol\": \"vless\", \"settings\": {\"clients\": []}}\n#vless\n ]\n}").unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&cfg).unwrap()).is_err());
        let msg = fix_json(&cfg, false).unwrap();
        assert!(msg.contains("strict=false"));
        fix_json(&cfg, true).unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&cfg).unwrap()).is_ok());
        let baks = fs::read_dir(&d).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains("bak-")).count();
        assert_eq!(baks, 1);
        let _ = fs::remove_dir_all(&d);
    }
}

// ---------------------------------------------------------------------------
// Remaining menu utilities: backup / restore / clearlog / domain / autokill

/// What the MEWING backup menu saves (same paths, minus logs and the big stuff).
pub const BACKUP_PATHS: [&str; 9] = [
    "etc/xray", "etc/vmess", "etc/vless", "etc/trojan", "etc/shadowsocks",
    "etc/ssh", "etc/kyt", "etc/limit", "etc/bot",
];

/// Create a tar.gz of the config dirs. Returns (path, bytes).
pub fn backup(to: Option<&Path>, root: &str) -> Result<(PathBuf, u64), String> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let dest: PathBuf = match to {
        Some(p) => p.to_path_buf(),
        None => {
            let day = accounts::date_after(0).replace('-', "");
            PathBuf::from(root).join(format!("vpnctl-backup-{day}-{:02}{:02}.tar.gz", (secs / 60) % 60, secs % 60))
        }
    };
    if let Some(parent) = dest.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let ds = dest.to_string_lossy().to_string();
    let mut args: Vec<String> = vec!["-czf".into(), ds.clone(), "-C".into(), "/".into()];
    for p in BACKUP_PATHS {
        if Path::new("/").join(p).exists() {
            args.push(p.to_string());
        }
    }
    let out = std::process::Command::new("tar").args(&args).output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("tar gagal: {}", String::from_utf8_lossy(&out.stderr)));
    }
    let size = fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
    Ok((dest, size))
}

/// Extract a backup archive over / (same as `menu/restore`).
pub fn restore(file: &Path) -> Result<String, String> {
    if !file.exists() {
        return Err(format!("file tidak ada: {}", file.display()));
    }
    let out = std::process::Command::new("tar").args(["-xzf", &file.to_string_lossy(), "-C", "/"]).output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("tar gagal: {}", String::from_utf8_lossy(&out.stderr)));
    }
    Ok(format!("restore {} selesai", file.display()))
}

/// Truncate Xray/nginx logs (menu/clearlog).
pub fn clearlog(files: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for f in files {
        let p = Path::new(f);
        if p.exists() {
            if fs::write(p, "").is_ok() {
                out.push(format!("dikosongkan: {f}"));
            }
        }
    }
    out
}

/// Read the active domain (first line of /etc/xray/domain).
pub fn domain_get(domain_file: &Path) -> String {
    fs::read_to_string(domain_file).unwrap_or_default().lines().next().unwrap_or("").trim().to_string()
}

/// Change the domain: rewrite the domain file and nginx server_names (backup first).
/// Returns list of changed files; with apply=false nothing is written.
pub fn domain_set(
    domain_file: &Path,
    nginx_files: &[&str],
    new_domain: &str,
    apply: bool,
) -> Result<Vec<String>, String> {
    if new_domain.is_empty() || new_domain.contains(char::is_whitespace) {
        return Err("domain tidak valid".into());
    }
    let old = domain_get(domain_file);
    let mut changes = vec![format!("{old} -> {new_domain}")];
    if apply {
        accounts::atomic_write(domain_file, format!("{new_domain}\n").as_bytes()).map_err(|e| e.to_string())?;
    }
    for f in nginx_files {
        let p = Path::new(f);
        let Ok(text) = fs::read_to_string(p) else { continue };
        if text.contains(new_domain) {
            continue;
        }
        let new_text = if !old.is_empty() && text.contains(&old) {
            text.replace(&old, new_domain)
        } else {
            text.clone()
        };
        if new_text != text {
            changes.push(format!("{f}: server_name diganti"));
            if apply {
                let _ = fs::copy(p, p.with_extension(format!("bak-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))));
                accounts::atomic_write(p, new_text.as_bytes()).map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(changes)
}

#[cfg(test)]
mod util_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "vpnctl-ops-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().subsec_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn backup_makes_archive() {
        let d = tmpdir("bk");
        let dest = d.join("b.tar.gz");
        let (p, sz) = backup(Some(&dest), &d.to_string_lossy()).unwrap();
        assert_eq!(p, dest);
        assert!(sz > 0);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn clearlog_and_domain() {
        let d = tmpdir("misc");
        let log = d.join("a.log");
        fs::write(&log, "hello").unwrap();
        clearlog(&[log.to_str().unwrap()]);
        assert_eq!(fs::read_to_string(&log).unwrap(), "");
        let df = d.join("domain");
        fs::write(&df, "old.example\n").unwrap();
        let ng = d.join("xray.conf");
        fs::write(&ng, "server_name old.example;\n").unwrap();
        let ch = domain_set(&df, &[ng.to_str().unwrap()], "new.example", false).unwrap();
        assert!(ch.len() >= 2);
        assert_eq!(fs::read_to_string(&df).unwrap(), "old.example\n");
        assert_eq!(domain_get(&df), "old.example");
        let _ = fs::remove_dir_all(&d);
    }
}
