//! SSH account bookkeeping, compatible with menu/addssh & menu/delssh.
//!
//! DB: /etc/ssh/.ssh.db, one line per account after a header:
//!   #ssh# <login> <password> <quotaGB> <ipLimit> "<DD Mon, YYYY>"
//! The bash menu also creates a Linux user (useradd -e DATE -s /bin/false -M)
//! and sets the password with `passwd`; `--system` here does the same, and is
//! off by default so tests and dry runs never touch /etc/passwd.

use crate::accounts::atomic_write;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshEntry {
    pub user: String,
    pub pass: String,
    pub quota: String,
    pub iplimit: String,
    pub exp: String, // as written by bash, e.g. "07 Jan, 2027"
}

const MK: &str = "#ssh#";

pub fn parse_line(line: &str) -> Option<SshEntry> {
    let t = line.trim();
    let rest = t.strip_prefix(MK)?;
    let f: Vec<&str> = rest.split_whitespace().collect();
    if f.len() < 5 {
        return None;
    }
    // expiry is the remainder: "07 Jan, 2027"
    let exp = f[4..].join(" ").trim_matches('"').to_string();
    Some(SshEntry {
        user: f[0].to_string(),
        pass: f[1].to_string(),
        quota: f[2].to_string(),
        iplimit: f[3].to_string(),
        exp,
    })
}

pub fn read_db(path: &Path) -> Vec<SshEntry> {
    let Ok(t) = fs::read_to_string(path) else { return Vec::new() };
    t.lines().filter_map(parse_line).collect()
}

/// Rewrite the DB keeping any non-account lines (the header) in place.
pub fn write_db(path: &Path, entries: &[SshEntry]) -> std::io::Result<()> {
    let old = fs::read_to_string(path).unwrap_or_default();
    let mut out = String::new();
    for l in old.lines() {
        if l.trim().starts_with(MK) {
            continue;
        }
        out.push_str(l);
        out.push('\n');
    }
    for e in entries {
        out.push_str(&format!(
            "{MK} {} {} {} {} \"{}\"\n",
            e.user, e.pass, e.quota, e.iplimit, e.exp
        ));
    }
    atomic_write(path, out.as_bytes())
}

fn months() -> [&'static str; 12] {
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
}

/// "DD Mon, YYYY" for `days` from today (same shape as `date +"%d %b, %Y"`).
pub fn exp_nice(days: u32) -> String {
    let iso = crate::accounts::date_after(days); // YYYY-MM-DD
    let mut it = iso.split('-');
    let (y, m, d) = (it.next().unwrap_or("1970"), it.next().unwrap_or("01"), it.next().unwrap_or("01"));
    let mi: usize = m.parse::<usize>().unwrap_or(1).saturating_sub(1).min(11);
    format!("{d} {}, {y}", months()[mi])
}

pub fn add(
    db: &Path,
    user: &str,
    pass: Option<&str>,
    days: u32,
    quota: &str,
    iplimit: &str,
    system: bool,
) -> Result<String, String> {
    if user.is_empty() {
        return Err("user kosong".into());
    }
    if read_db(db).iter().any(|e| e.user == user) {
        return Err(format!("user {user} sudah ada di .ssh.db"));
    }
    let pass = pass.map(|s| s.to_string()).unwrap_or_else(rand_pass);
    let exp = exp_nice(days);
    let mut v = read_db(db);
    v.push(SshEntry { user: user.into(), pass: pass.clone(), quota: quota.into(), iplimit: iplimit.into(), exp: exp.clone() });
    write_db(db, &v).map_err(|e| e.to_string())?;
    if system {
        apply_add(user, &pass, days)?;
    }
    Ok(format!("ditambah ssh {user} exp=\"{exp}\" pass={pass} system={system}"))
}

fn apply_add(user: &str, pass: &str, days: u32) -> Result<(), String> {
    let date = crate::accounts::date_after(days);
    let st = std::process::Command::new("useradd")
        .args(["-e", &date, "-s", "/bin/false", "-M", user])
        .status()
        .map_err(|e| e.to_string())?;
    if !st.success() {
        return Err(format!("useradd gagal ({st})"));
    }
    // passwd reads the password twice from stdin
    use std::io::Write;
    let mut child = std::process::Command::new("passwd")
        .arg(user)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut si) = child.stdin.take() {
        let _ = si.write_all(format!("{pass}\n{pass}\n").as_bytes());
    }
    let _ = child.wait();
    Ok(())
}

pub fn remove(db: &Path, user: &str, system: bool) -> Result<String, String> {
    let mut v = read_db(db);
    let before = v.len();
    v.retain(|e| e.user != user);
    if v.len() == before {
        return Err(format!("user {user} tidak ada di .ssh.db"));
    }
    write_db(db, &v).map_err(|e| e.to_string())?;
    if system {
        let _ = std::process::Command::new("userdel").arg(user).status();
    }
    Ok(format!("dihapus ssh {user} system={system}"))
}

pub fn renew(db: &Path, user: &str, days: u32, system: bool) -> Result<String, String> {
    let mut v = read_db(db);
    let Some(e) = v.iter_mut().find(|e| e.user == user) else {
        return Err(format!("user {user} tidak ada di .ssh.db"));
    };
    let old = e.exp.clone();
    e.exp = exp_nice(days);
    let new_exp = e.exp.clone();
    write_db(db, &v).map_err(|e| e.to_string())?;
    if system {
        let date = crate::accounts::date_after(days);
        let _ = std::process::Command::new("chage").args(["-E", &date, user]).status();
    }
    Ok(format!("renew ssh {user}: \"{old}\" -> \"{new_exp}\" system={system}"))
}

fn rand_pass() -> String {
    use std::io::Read;
    let mut b = [0u8; 8];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut b);
    }
    const ALPA: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    b.iter().map(|x| ALPA[*x as usize % ALPA.len()] as char).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "vpnctl-ssh-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn parse_bash_line() {
        let e = parse_line("#ssh# budi rahasia 0 2 \"07 Jan, 2027\"").unwrap();
        assert_eq!(e.user, "budi");
        assert_eq!(e.pass, "rahasia");
        assert_eq!(e.quota, "0");
        assert_eq!(e.iplimit, "2");
        assert_eq!(e.exp, "07 Jan, 2027");
        assert!(parse_line("& plughin Account").is_none());
    }

    #[test]
    fn add_requires_system_off_by_default() {
        let d = tmpdir();
        let db = d.join(".ssh.db");
        fs::write(&db, "& plughin Account\n").unwrap();
        add(&db, "tester", Some("pw123"), 30, "0", "0", false).unwrap();
        let t = fs::read_to_string(&db).unwrap();
        assert!(t.starts_with("& plughin Account\n"), "header harus tetap ada: {t}");
        assert!(t.contains("#ssh# tester pw123 0 0 \""), "{t}");
        assert!(add(&db, "tester", None, 1, "0", "0", false).is_err());
        renew(&db, "tester", 5, false).unwrap();
        remove(&db, "tester", false).unwrap();
        assert!(read_db(&db).is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn date_shape() {
        let s = exp_nice(0);
        assert!(s.contains(','), "{s}");
        assert_eq!(s.split_whitespace().count(), 3);
    }
}

// ---------------------------------------------------------------------------
// Sessions + per-user IP/login limit (port of menu/cekssh and files/limitssh-ip)

/// One active login found in the auth log for a still-running process.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Session {
    pub user: String,
    pub ip: String,
}

fn pid_of(line: &str) -> Option<u32> {
    // "sshd[1234]:" or "dropbear[1234]:"
    let i = line.find('[')?;
    let j = line[i + 1..].find(']')?;
    line[i + 1..i + 1 + j].parse().ok()
}

/// Parse auth.log: the last successful login per (pid) that is still alive.
/// Handles sshd (`Accepted password|publickey for u from ip`) and dropbear
/// (`Password auth succeeded for 'u' from ip`).
pub fn parse_sessions(log: &str, alive: &std::collections::BTreeSet<u32>) -> Vec<Session> {
    let mut per_pid: std::collections::BTreeMap<u32, Session> = std::collections::BTreeMap::new();
    for line in log.lines() {
        let Some(pid) = pid_of(line) else { continue };
        if !alive.contains(&pid) {
            continue;
        }
        let sess = if line.contains("sshd[") {
            // ... Accepted (password|publickey) for <user> from <ip> port N ssh2
            let Some(pos) = line.find("Accepted ") else { continue };
            let rest: Vec<&str> = line[pos..].split_whitespace().collect();
            // Accepted password for user from ip port ...
            if rest.len() < 6 {
                continue;
            }
            Some(Session { user: rest[3].to_string(), ip: rest[5].to_string() })
        } else if line.contains("dropbear[") && line.contains("Password auth succeeded") {
            // ... Password auth succeeded for 'user' from ip:port
            let Some(pos) = line.find("for '") else { continue };
            let after = &line[pos + 5..];
            let Some(end) = after.find('\'') else { continue };
            let user = after[..end].to_string();
            let Some(fpos) = line.find(" from ") else { continue };
            let ip = line[fpos + 6..].split(':').next().unwrap_or("").to_string();
            Some(Session { user, ip })
        } else {
            None
        };
        if let Some(s) = sess {
            per_pid.insert(pid, s);
        }
    }
    let mut v: Vec<Session> = per_pid.into_values().collect();
    v.sort();
    v.dedup();
    v
}

/// Distinct IPs currently logged in per user.
pub fn sessions_by_user(sessions: &[Session]) -> std::collections::BTreeMap<String, usize> {
    // same semantics as bash `cekssh | grep user | wc -l` — count lines per user
    let mut m: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for s in sessions {
        *m.entry(s.user.clone()).or_default() += 1;
    }
    m
}

#[derive(Debug, Clone)]
pub struct SshOver {
    pub user: String,
    pub logins: usize,
    pub limit: usize,
}

/// Compare /etc/kyt/limit/ssh/ip/<user> with active logins.
pub fn limit_check(limit_dir: &Path, sessions: &[Session]) -> Vec<SshOver> {
    let counts = sessions_by_user(sessions);
    let dir = limit_dir.join("ip");
    let Ok(rd) = fs::read_dir(&dir) else { return Vec::new() };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let user = ent.file_name().to_string_lossy().to_string();
        let Ok(t) = fs::read_to_string(ent.path()) else { continue };
        let Ok(limit) = t.trim().parse::<usize>() else { continue };
        if limit == 0 {
            continue;
        }
        let n = counts.get(&user).copied().unwrap_or(0);
        if n > limit {
            out.push(SshOver { user, logins: n, limit });
        }
    }
    out
}

/// Lock the account now and queue an unlock 15 minutes later via `at`
/// (same as `files/limitssh-ip`: `passwd -l u` + `echo "passwd -u u" | at now + 15 minutes`).
pub fn lock(over: &[SshOver]) -> Vec<String> {
    use std::io::Write;
    let mut done = Vec::new();
    for o in over {
        let st = std::process::Command::new("passwd").args(["-l", &o.user]).status();
        let locked = st.map(|s| s.success()).unwrap_or(false);
        let mut scheduled = false;
        if let Ok(mut c) = std::process::Command::new("at")
            .args(["now", "+", "15", "minutes"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            if let Some(mut si) = c.stdin.take() {
                let _ = si.write_all(format!("passwd -u {}\n", o.user).as_bytes());
            }
            scheduled = c.wait().map(|s| s.success()).unwrap_or(false);
        }
        done.push(format!(
            "{}: {} login > {} ; locked={} unlock15m_scheduled={}",
            o.user, o.logins, o.limit, locked, scheduled
        ));
    }
    done
}

#[cfg(test)]
mod session_tests {
    use super::*;
    use std::collections::BTreeSet;

    const LOG: &str = "\
Dec 23 05:00:01 host sshd[100]: Accepted password for budi from 10.0.0.1 port 1111 ssh2
Dec 23 05:00:02 host sshd[101]: Accepted password for budi from 10.0.0.2 port 2222 ssh2
Dec 23 05:00:03 host sshd[102]: Accepted password for siti from 10.0.0.9 port 3333 ssh2
Dec 23 05:00:04 host dropbear[200]: Password auth succeeded for 'budi' from 10.0.0.3:4444
Dec 23 05:00:05 host sshd[103]: Accepted password for dead from 10.0.0.8 port 1 ssh2
";

    #[test]
    fn parses_alive_sessions_only() {
        let alive: BTreeSet<u32> = [100, 101, 102, 200].into_iter().collect();
        let s = parse_sessions(LOG, &alive);
        assert_eq!(s.len(), 4);
        assert!(s.iter().all(|x| x.user != "dead"));
        let m = sessions_by_user(&s);
        assert_eq!(m["budi"], 3);
        assert_eq!(m["siti"], 1);
    }

    #[test]
    fn limit_check_flags_over() {
        let d = std::env::temp_dir().join(format!(
            "vpnctl-sshlim-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos()
        ));
        fs::create_dir_all(d.join("ip")).unwrap();
        fs::write(d.join("ip/budi"), "2\n").unwrap(); // 3 > 2
        fs::write(d.join("ip/siti"), "5\n").unwrap(); // ok
        let alive: BTreeSet<u32> = [100, 101, 102, 200].into_iter().collect();
        let over = limit_check(&d, &parse_sessions(LOG, &alive));
        assert_eq!(over.len(), 1);
        assert_eq!(over[0].user, "budi");
        let _ = fs::remove_dir_all(&d);
    }
}
