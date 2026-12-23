//! Account operations for the MEWING tunnel: JSON-native instead of `sed`.
//!
//! DB files stay compatible with the bash menus:
//!   /etc/vless/.vless.db   lines: "#&  user YYYY-MM-DD uuid"
//!   /etc/vmess/.vmess.db   lines: "### user YYYY-MM-DD uuid"
//!   /etc/trojan/.trojan.db lines: "#!  user YYYY-MM-DD uuid"

use crate::parse_xray;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PROTOS: [&str; 4] = ["vless", "vmess", "trojan", "shadowsocks"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub user: String,
    pub exp: String,
    pub uuid: String,
    pub quota: String,
    pub iplimit: String,
}

/// Menu bash menulis semua DB (vless/vmess/trojan/shadowsocks) dengan awalan "###".
fn marker(_proto: &str) -> &'static str {
    "###"
}

pub fn db_path(db_dir: &Path, proto: &str) -> PathBuf {
    db_dir.join(proto).join(format!(".{proto}.db"))
}

pub fn read_db(db_dir: &Path, proto: &str) -> Vec<Entry> {
    let Ok(text) = fs::read_to_string(db_path(db_dir, proto)) else {
        return Vec::new();
    };
    let m = marker(proto);
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix(m) else { continue };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        let (user, exp, uuid) = (f[0], f[1], f[2]);
        let quota = f.get(3).copied().unwrap_or("0").to_string();
        let iplimit = f.get(4).copied().unwrap_or("0").to_string();
        out.push(Entry { user: user.into(), exp: exp.into(), uuid: uuid.into(), quota, iplimit });
    }
    out
}

pub fn write_db(db_dir: &Path, proto: &str, entries: &[Entry]) -> std::io::Result<()> {
    let p = db_path(db_dir, proto);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    let m = marker(proto);
    let mut s = String::new();
    for e in entries {
        if proto == "shadowsocks" {
            s.push_str(&format!("{m} {} {} {}\n", e.user, e.exp, e.uuid));
        } else {
            s.push_str(&format!("{m} {} {} {} {} {}\n", e.user, e.exp, e.uuid, e.quota, e.iplimit));
        }
    }
    atomic_write(&p, s.as_bytes())
}

/// Write to a temp file in the same directory and rename, so a crash never
/// leaves a half-written config behind.
pub fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mode = fs::metadata(path).map(|m| m.permissions()).ok();
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&tmp, data)?;
    if let Some(m) = mode {
        let _ = fs::set_permissions(&tmp, m);
    }
    fs::rename(&tmp, path)
}

/// "YYYY-MM-DD" for `days` from now (UTC date; matches `date -d` style output).
pub fn date_after(days: u32) -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let total_days = (secs / 86400) as i64 + days as i64;
    civil_from_days(total_days)
}

/// Howard Hinnant's days -> civil date (proleptic Gregorian).
pub fn civil_from_days(z: i64) -> String {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn backup(path: &Path) -> Option<PathBuf> {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let b = path.with_extension(format!("bak-{secs}"));
    fs::copy(path, &b).ok().map(|_| b)
}

pub fn write_config(cfg_path: &Path, cfg: &Value, dry_run: bool) -> Result<Option<PathBuf>, String> {
    let text = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    // validate before touching disk
    serde_json::from_str::<Value>(&text).map_err(|e| format!("serialised config invalid: {e}"))?;
    if dry_run {
        return Ok(None);
    }
    let b = backup(cfg_path);
    atomic_write(cfg_path, text.as_bytes()).map_err(|e| e.to_string())?;
    Ok(b)
}

pub fn inbounds_for<'a>(cfg: &'a mut Value, proto: &str) -> Vec<&'a mut Value> {
    let mut out = Vec::new();
    if let Some(arr) = cfg.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
        for ib in arr.iter_mut() {
            if ib.get("protocol").and_then(|v| v.as_str()) == Some(proto) {
                out.push(ib);
            }
        }
    }
    out
}


/// True when the config has a client with this uuid in any inbound of `proto`.
pub fn in_config(cfg: &Value, proto: &str, uuid: &str) -> bool {
    let mut c = cfg.clone();
    for ib in inbounds_for(&mut c, proto) {
        if let Some(cl) = ib.get("settings").and_then(|s| s.get("clients")).and_then(|v| v.as_array()) {
            for x in cl {
                let id = x.get("id").or_else(|| x.get("password")).and_then(|v| v.as_str());
                if id == Some(uuid) {
                    return true;
                }
            }
        }
    }
    false
}

/// Users that are in the DB but missing from the Xray config (locked).
pub fn locked_users(cfg: &Value, db_dir: &Path, proto: &str) -> Vec<Entry> {
    read_db(db_dir, proto).into_iter().filter(|e| !in_config(cfg, proto, &e.uuid)).collect()
}

/// Lock: drop the client from the config only (DB row stays).
pub fn lock_client(cfg_path: &Path, proto: &str, user: &str) -> Result<String, String> {
    let text = fs::read_to_string(cfg_path).map_err(|e| format!("baca config: {e}"))?;
    let mut cfg = parse_xray(&text).map_err(|e| format!("config tidak bisa diparse: {e}"))?;
    let mut removed = 0usize;
    for ib in inbounds_for(&mut cfg, proto) {
        if let Some(cl) = ib.get_mut("settings").and_then(|s| s.get_mut("clients")).and_then(|c| c.as_array_mut()) {
            let before = cl.len();
            cl.retain(|c| c.get("email").and_then(|v| v.as_str()) != Some(user));
            removed += before - cl.len();
        }
    }
    if removed == 0 {
        return Err(format!("user {user} tidak ada di config {proto}"));
    }
    write_config(cfg_path, &cfg, false)?;
    Ok(format!("lock {user}: {removed} klien dilepas dari config"))
}

/// Unlock: put the client back from its DB row.
pub fn unlock_client(cfg_path: &Path, db_dir: &Path, proto: &str, user: &str) -> Result<String, String> {
    let e = read_db(db_dir, proto)
        .into_iter()
        .find(|e| e.user == user)
        .ok_or_else(|| format!("user {user} tidak ada di db {proto}"))?;
    let text = fs::read_to_string(cfg_path).map_err(|e| format!("baca config: {e}"))?;
    let mut cfg = parse_xray(&text).map_err(|e| format!("config tidak bisa diparse: {e}"))?;
    if in_config(&cfg, proto, &e.uuid) {
        return Ok(format!("unlock {user}: sudah aktif"));
    }
    let mut added = 0usize;
    for ib in inbounds_for(&mut cfg, proto) {
        let clients = ib
            .get_mut("settings")
            .and_then(|s| s.get_mut("clients"))
            .and_then(|c| c.as_array_mut())
            .ok_or("inbound tanpa settings.clients")?;
        let mut client = json!({ "email": user });
        match proto {
            "trojan" => client["password"] = json!(e.uuid),
            "shadowsocks" => {
                client["password"] = json!(e.uuid);
                client["method"] = json!("aes-128-gcm");
            }
            _ => {
                client["id"] = json!(e.uuid);
                if proto == "vmess" {
                    client["alterId"] = json!(0);
                }
            }
        }
        clients.push(client);
        added += 1;
    }
    write_config(cfg_path, &cfg, false)?;
    Ok(format!("unlock {user}: ditambah ke {added} inbound"))
}

fn update_db_entry(db_dir: &Path, proto: &str, user: &str, f: impl FnOnce(&mut Entry)) -> Result<(), String> {
    let mut db = read_db(db_dir, proto);
    let e = db.iter_mut().find(|e| e.user == user).ok_or_else(|| format!("user {user} tidak ada di db {proto}"))?;
    f(e);
    write_db(db_dir, proto, &db).map_err(|e| format!("tulis db: {e}"))
}

/// Change the IP limit of an account (DB + /etc/kyt/limit/<proto>/ip/<user>).
pub fn set_ip_limit(db_dir: &Path, proto: &str, user: &str, limit: &str) -> Result<String, String> {
    let n: usize = limit.trim().parse().map_err(|_| "limit harus angka".to_string())?;
    update_db_entry(db_dir, proto, user, |e| e.iplimit = n.to_string())?;
    let dir = db_dir.join("kyt").join("limit").join(proto).join("ip");
    if n == 0 {
        let _ = fs::remove_file(dir.join(user));
    } else {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        fs::write(dir.join(user), format!("{n}\n")).map_err(|e| e.to_string())?;
    }
    Ok(format!("limit IP {proto} {user} -> {n}"))
}

/// Change the quota of an account (DB + /etc/<proto>/<user> in bytes).
pub fn set_quota(db_dir: &Path, proto: &str, user: &str, gb: &str) -> Result<String, String> {
    let g: u64 = gb.trim().parse().map_err(|_| "quota harus angka (GB)".to_string())?;
    update_db_entry(db_dir, proto, user, |e| e.quota = g.to_string())?;
    let dir = db_dir.join(proto);
    let p = dir.join(user);
    if g == 0 {
        let _ = fs::remove_file(p);
    } else {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        fs::write(p, format!("{}\n", g * 1024 * 1024 * 1024)).map_err(|e| e.to_string())?;
    }
    Ok(format!("quota {proto} {user} -> {g} GB"))
}

/// Add a client to every inbound whose protocol matches (ws + grpc).
pub fn add(
    cfg_path: &Path,
    db_dir: &Path,
    proto: &str,
    user: &str,
    days: u32,
    uuid: Option<&str>,
    quota: &str,
    iplimit: &str,
    dry_run: bool,
) -> Result<String, String> {
    if !PROTOS.contains(&proto) {
        return Err(format!("proto harus salah satu dari {:?}", PROTOS));
    }
    if read_db(db_dir, proto).iter().any(|e| e.user == user) {
        return Err(format!("user {user} sudah ada di {proto}"));
    }
    let text = fs::read_to_string(cfg_path).map_err(|e| format!("baca config: {e}"))?;
    let mut cfg = parse_xray(&text).map_err(|e| format!("config tidak bisa diparse: {e}"))?;
    let uuid = uuid.map(|s| s.to_string()).unwrap_or_else(new_uuid);
    let exp = date_after(days);

    let mut touched = 0usize;
    for ib in inbounds_for(&mut cfg, proto) {
        let settings = ib.get_mut("settings").ok_or("inbound tanpa settings")?;
        let clients = settings
            .get_mut("clients")
            .and_then(|v| v.as_array_mut())
            .ok_or("inbound tanpa settings.clients")?;
        let mut client = json!({ "email": user });
        match proto {
            "trojan" => client["password"] = json!(uuid),
            "shadowsocks" => {
                client["password"] = json!(uuid);
                client["method"] = json!("aes-128-gcm");
            }
            _ => {
                client["id"] = json!(uuid);
                if proto == "vmess" {
                    client["alterId"] = json!(0);
                }
            }
        }
        clients.push(client);
        touched += 1;
    }
    if touched == 0 {
        return Err(format!("tidak ada inbound dengan protocol {proto}"));
    }
    let b = write_config(cfg_path, &cfg, dry_run)?;
    if !dry_run {
        let mut db = read_db(db_dir, proto);
        db.push(Entry {
            user: user.into(),
            exp: exp.clone(),
            uuid: uuid.clone(),
            quota: quota.to_string(),
            iplimit: iplimit.to_string(),
        });
        write_db(db_dir, proto, &db).map_err(|e| format!("tulis db: {e}"))?;
    }
    Ok(format!(
        "{} {user} exp={exp} uuid={uuid} inbounds={touched} backup={}",
        if dry_run { "DRY-RUN tambah" } else { "ditambah" },
        b.map(|p| p.display().to_string()).unwrap_or_else(|| "-".into())
    ))
}

pub fn remove(
    cfg_path: &Path,
    db_dir: &Path,
    proto: &str,
    user: &str,
    dry_run: bool,
) -> Result<String, String> {
    let text = fs::read_to_string(cfg_path).map_err(|e| format!("baca config: {e}"))?;
    let mut cfg = parse_xray(&text).map_err(|e| format!("config tidak bisa diparse: {e}"))?;
    let mut removed = 0usize;
    for ib in inbounds_for(&mut cfg, proto) {
        if let Some(clients) =
            ib.get_mut("settings").and_then(|s| s.get_mut("clients")).and_then(|c| c.as_array_mut())
        {
            let before = clients.len();
            clients.retain(|c| c.get("email").and_then(|v| v.as_str()) != Some(user));
            removed += before - clients.len();
        }
    }
    if removed == 0 {
        return Err(format!("user {user} tidak ditemukan di config {proto}"));
    }
    let b = write_config(cfg_path, &cfg, dry_run)?;
    if !dry_run {
        let db: Vec<Entry> = read_db(db_dir, proto).into_iter().filter(|e| e.user != user).collect();
        write_db(db_dir, proto, &db).map_err(|e| format!("tulis db: {e}"))?;
    }
    Ok(format!(
        "{} {user} dari {proto}: clients dihapus={removed} backup={}",
        if dry_run { "DRY-RUN hapus" } else { "dihapus" },
        b.map(|p| p.display().to_string()).unwrap_or_else(|| "-".into())
    ))
}

pub fn renew(db_dir: &Path, proto: &str, user: &str, days: u32, dry_run: bool) -> Result<String, String> {
    let mut db = read_db(db_dir, proto);
    let Some(e) = db.iter_mut().find(|e| e.user == user) else {
        return Err(format!("user {user} tidak ada di db {proto}"));
    };
    let old = e.exp.clone();
    e.exp = date_after(days);
    let new_exp = e.exp.clone();
    if !dry_run {
        write_db(db_dir, proto, &db).map_err(|e| format!("tulis db: {e}"))?;
    }
    Ok(format!("{} {user}: {old} -> {new_exp}", if dry_run { "DRY-RUN renew" } else { "renew" }))
}

fn new_uuid() -> String {
    // v4 UUID from /dev/urandom
    let mut b = [0u8; 16];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut b);
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Minimal helper used by the CLI: list entries for all protocols.
pub fn list_all(db_dir: &Path) -> Vec<(&'static str, Entry)> {
    let mut out = Vec::new();
    for p in PROTOS {
        for e in read_db(db_dir, p) {
            out.push((p, e));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("vpnctl-test-{}-{}", std::process::id(), rand()));
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn rand() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().subsec_nanos() as u64
    }

    const CFG: &str = r#"{
 "inbounds": [
  {"port": 10001, "protocol": "vless", "settings": {"clients": [{"id": "11111111-1111-4111-8111-111111111111"}]}, "streamSettings": {"network": "ws"}},
#vless
  {"port": 10005, "protocol": "vless", "settings": {"clients": [{"id": "11111111-1111-4111-8111-111111111111"}]}, "streamSettings": {"network": "grpc"}},
#vlessgrpc
  {"port": 10003, "protocol": "trojan", "settings": {"clients": []}, "streamSettings": {"network": "ws"}}
 ]
}"#;

    #[test]
    fn add_then_remove_vless() {
        let d = tmpdir();
        let cfgp = d.join("config.json");
        fs::write(&cfgp, CFG).unwrap();
        let msg = add(&cfgp, &d, "vless", "budi", 30, Some("22222222-2222-4222-8222-222222222222"), "0", "0", false).unwrap();
        assert!(msg.contains("inbounds=2"), "{msg}");
        // must now be strict JSON, with the client in both vless inbounds
        let v: Value = serde_json::from_str(&fs::read_to_string(&cfgp).unwrap()).unwrap();
        let n = v["inbounds"].as_array().unwrap().iter()
            .filter(|i| i["protocol"] == "vless")
            .all(|i| i["settings"]["clients"].as_array().unwrap().len() == 2);
        assert!(n);
        let db = read_db(&d, "vless");
        assert_eq!(db.len(), 1);
        assert_eq!(db[0].user, "budi");
        assert_eq!(db[0].uuid, "22222222-2222-4222-8222-222222222222");
        // remove
        remove(&cfgp, &d, "vless", "budi", false).unwrap();
        let v: Value = serde_json::from_str(&fs::read_to_string(&cfgp).unwrap()).unwrap();
        let n = v["inbounds"].as_array().unwrap().iter()
            .filter(|i| i["protocol"] == "vless")
            .all(|i| i["settings"]["clients"].as_array().unwrap().len() == 1);
        assert!(n);
        assert!(read_db(&d, "vless").is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn dry_run_writes_nothing() {
        let d = tmpdir();
        let cfgp = d.join("config.json");
        fs::write(&cfgp, CFG).unwrap();
        let before = fs::read_to_string(&cfgp).unwrap();
        add(&cfgp, &d, "trojan", "siti", 7, None, "0", "0", true).unwrap();
        assert_eq!(fs::read_to_string(&cfgp).unwrap(), before);
        assert!(read_db(&d, "trojan").is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn duplicate_rejected() {
        let d = tmpdir();
        let cfgp = d.join("config.json");
        fs::write(&cfgp, CFG).unwrap();
        add(&cfgp, &d, "vless", "ani", 10, None, "0", "0", false).unwrap();
        assert!(add(&cfgp, &d, "vless", "ani", 10, None, "0", "0", false).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn renew_changes_expiry() {
        let d = tmpdir();
        let cfgp = d.join("config.json");
        fs::write(&cfgp, CFG).unwrap();
        add(&cfgp, &d, "vless", "dodi", 1, None, "0", "0", false).unwrap();
        let msg = renew(&d, "vless", "dodi", 30, false).unwrap();
        assert!(msg.contains("->"));
        assert_eq!(read_db(&d, "vless")[0].exp, date_after(30));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn date_math() {
        assert_eq!(civil_from_days(0), "1970-01-01");
        assert_eq!(civil_from_days(19723), "2024-01-01"); // 2024-01-01 epoch day
    }
}
