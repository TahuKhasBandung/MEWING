//! Interactive menu (parity with the MEWING `menu` screen, simplified).
//!
//! All prompts go through the passed reader/writer so the flow can be tested
//! with a scripted stdin instead of a TTY.

use crate::accounts;
use crate::{limit, ops, ssh};
use std::io::{BufRead, Write};
use std::path::Path;

fn ask<R: BufRead>(r: &mut R, prompt: &str) -> String {
    let mut s = String::new();
    let _ = r.read_line(&mut s);
    let _ = prompt;
    s.trim().to_string()
}

fn print_menu<W: Write>(w: &mut W) {
    let _ = writeln!(w, "\n== vpnctl MEWING ==");
    let _ = writeln!(w, " 1) status        2) daftar akun    3) tambah xray");
    let _ = writeln!(w, " 4) hapus xray    5) renew xray     6) tambah SSH");
    let _ = writeln!(w, " 7) hapus SSH     8) limit IP       9) quota");
    let _ = writeln!(w, "10) expire       11) fix-json      12) port");
    let _ = writeln!(w, "13) backup       14) restore       15) clearlog");
    let _ = writeln!(w, "16) domain       17) autokill");
    let _ = writeln!(w, "18) python (kyt)");
    let _ = writeln!(w, " q) keluar");
}

/// Run one menu loop. Returns when the user picks `q` or input ends.
pub fn run<R: BufRead, W: Write>(
    r: &mut R,
    w: &mut W,
    cfg: &Path,
    db_dir: &Path,
) -> std::io::Result<()> {
    loop {
        print_menu(w);
        let _ = write!(w, "Pilih: ");
        let _ = w.flush();
        let ch = ask(r, "");
        if ch.is_empty() {
            return Ok(()); // EOF
        }
        match ch.as_str() {
            "q" | "Q" => return Ok(()),
            "1" => {
                let _ = write!(w, "{}", ops::status(db_dir, cfg));
            }
            "2" => {
                let rows = accounts::list_all(db_dir);
                if rows.is_empty() {
                    let _ = writeln!(w, "(kosong)");
                }
                for (p, e) in rows {
                    let _ = writeln!(w, "{p:<11} {:<16} exp {} {}", e.user, e.exp, e.uuid);
                }
                let ssh_rows = ssh::read_db(&db_dir.join("ssh/.ssh.db"));
                for e in ssh_rows {
                    let _ = writeln!(w, "{:<11} {:<16} exp {}", "ssh", e.user, e.exp);
                }
            }
            "3" => {
                let _ = write!(w, "proto (vless/vmess/trojan/shadowsocks): ");
                let _ = w.flush();
                let proto = ask(r, "");
                let _ = write!(w, "user: ");
                let _ = w.flush();
                let user = ask(r, "");
                let _ = write!(w, "uuid (kosong=acak): ");
                let _ = w.flush();
                let uuid = ask(r, "");
                let _ = write!(w, "hari: ");
                let _ = w.flush();
                let days: u32 = ask(r, "").parse().unwrap_or(30);
                let _ = write!(w, "quota GB (0=tanpa): ");
                let _ = w.flush();
                let quota_gb = ask(r, "");
                let _ = write!(w, "limit IP (0=tanpa): ");
                let _ = w.flush();
                let iplim = ask(r, "");
                let uuid_opt = if uuid.is_empty() { None } else { Some(uuid.as_str()) };
                match accounts::add(cfg, db_dir, &proto, &user, days, uuid_opt, &quota_gb, &iplim, false) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                        // quota file like menu/addvless: /etc/<proto>/<user> in bytes
                        if let Ok(gb) = quota_gb.parse::<u64>() {
                            if gb > 0 {
                                let dir = db_dir.join(&proto);
                                let _ = std::fs::create_dir_all(&dir);
                                let _ = std::fs::write(dir.join(&user), format!("{}\n", gb * 1024 * 1024 * 1024));
                            }
                        }
                        if let Ok(l) = iplim.parse::<usize>() {
                            if l > 0 {
                                let dir = db_dir.join("kyt").join("limit").join(&proto).join("ip");
                                let _ = std::fs::create_dir_all(&dir);
                                let _ = std::fs::write(dir.join(&user), format!("{l}\n"));
                            }
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            "4" => {
                let _ = write!(w, "proto: ");
                let _ = w.flush();
                let proto = ask(r, "");
                let _ = write!(w, "user: ");
                let _ = w.flush();
                let user = ask(r, "");
                match accounts::remove(cfg, db_dir, &proto, &user, false) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            "5" => {
                let _ = write!(w, "proto: ");
                let _ = w.flush();
                let proto = ask(r, "");
                let _ = write!(w, "user: ");
                let _ = w.flush();
                let user = ask(r, "");
                let _ = write!(w, "hari: ");
                let _ = w.flush();
                let days: u32 = ask(r, "").parse().unwrap_or(30);
                match accounts::renew(db_dir, &proto, &user, days, false) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            "6" => {
                let _ = write!(w, "user: ");
                let _ = w.flush();
                let user = ask(r, "");
                let _ = write!(w, "password (kosong=acak): ");
                let _ = w.flush();
                let pw = ask(r, "");
                let _ = write!(w, "hari: ");
                let _ = w.flush();
                let days: u32 = ask(r, "").parse().unwrap_or(30);
                let db = db_dir.join("ssh/.ssh.db");
                let pw_opt = if pw.is_empty() { None } else { Some(pw.as_str()) };
                match ssh::add(&db, &user, pw_opt, days, "0", "0", false) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            "7" => {
                let _ = write!(w, "user: ");
                let _ = w.flush();
                let user = ask(r, "");
                match ssh::remove(&db_dir.join("ssh/.ssh.db"), &user, false) {
                    Ok(m) => {
                        let _ = writeln!(w, "OK {m}");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            "8" => {
                let log = std::fs::read_to_string("/var/log/xray/access.log").unwrap_or_default();
                let (over, _all) = limit::check(&db_dir.join("kyt/limit"), &log);
                if over.is_empty() {
                    let _ = writeln!(w, "tidak ada yang lewat limit");
                }
                for o in over {
                    let _ = writeln!(w, "OVER {} {} ({} ip > {})", o.proto, o.user, o.ips, o.limit);
                }
            }
            "9" => {
                let _ = writeln!(w, "(quota butuh xray hidup: jalankan `vpnctl quota check` di terminal)");
            }
            "10" => {
                let today = ops::today();
                let ex = ops::expired_xray(db_dir, &today);
                let _ = writeln!(w, "expired xray: {}", ex.len());
                for e in ex {
                    let _ = writeln!(w, "  {} {}", e.proto, e.user);
                }
                let ssh_ex = ops::expired_ssh(&db_dir.join("ssh/.ssh.db"), &today);
                let _ = writeln!(w, "expired ssh: {}", ssh_ex.len());
            }
            "11" => match ops::fix_json(cfg, false) {
                Ok(m) => {
                    let _ = writeln!(w, "{m}");
                }
                Err(e) => {
                    let _ = writeln!(w, "GAGAL: {e}");
                }
            },
            "12" => {
                let u = crate::used_ports();
                let _ = writeln!(w, "port terpakai: {} ; contoh bebas: {:?}", u.len(), crate::free_ports(3000, 5));
            }
            "13" => match ops::backup(None, "/root") {
                Ok((p, sz)) => {
                    let _ = writeln!(w, "backup {} ({sz} bytes)", p.display());
                }
                Err(e) => {
                    let _ = writeln!(w, "GAGAL: {e}");
                }
            },
            "14" => {
                let _ = write!(w, "file backup: ");
                let _ = w.flush();
                let file = ask(r, "");
                match ops::restore(Path::new(&file)) {
                    Ok(m) => {
                        let _ = writeln!(w, "{m}");
                    }
                    Err(e) => {
                        let _ = writeln!(w, "GAGAL: {e}");
                    }
                }
            }
            "15" => {
                let _ = write!(w, "apply? (y/N): ");
                let _ = w.flush();
                let yn = ask(r, "");
                if yn.eq_ignore_ascii_case("y") {
                    for m in ops::clearlog(&[
                        "/var/log/xray/access.log",
                        "/var/log/xray/error.log",
                        "/var/log/nginx/access.log",
                        "/var/log/nginx/error.log",
                    ]) {
                        let _ = writeln!(w, "{m}");
                    }
                } else {
                    let _ = writeln!(w, "dibatalkan");
                }
            }
            "16" => {
                let cur = ops::domain_get(Path::new("/etc/xray/domain"));
                let _ = write!(w, "domain sekarang {cur}; baru (kosong=batal): ");
                let _ = w.flush();
                let d = ask(r, "");
                if !d.is_empty() {
                    match ops::domain_set(
                        Path::new("/etc/xray/domain"),
                        &["/etc/nginx/conf.d/xray.conf"],
                        &d,
                        false,
                    ) {
                        Ok(ch) => {
                            for c in ch {
                                let _ = writeln!(w, "{c} (dry-run; pakai `vpnctl domain {} --apply`)", d);
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = writeln!(w, "GAGAL: {e}");
                        }
                    }
                }
            }
            "17" => {
                let out = std::process::Command::new("systemctl")
                    .args(["is-active", "vpnctl-limit.timer"])
                    .output();
                let st = out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
                let _ = writeln!(w, "autokill (vpnctl-limit.timer): {st}");
            }
            "18" => {
                let _ = write!(w, "module python (mis. kyt): ");
                let _ = w.flush();
                let m = ask(r, "");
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
            _ => {
                let _ = writeln!(w, "pilihan tidak dikenal");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmpdir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "vpnctl-menu-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().subsec_nanos()
        ));
        for p in ["vless", "vmess", "trojan", "shadowsocks", "ssh", "xray"] {
            std::fs::create_dir_all(d.join(p)).unwrap();
        }
        std::fs::write(
            d.join("xray/config.json"),
            r#"{"inbounds":[{"port":10001,"protocol":"vless","settings":{"clients":[]},"streamSettings":{"network":"ws"}}]}"#,
        )
        .unwrap();
        d
    }

    #[test]
    fn scripted_add_list_quit() {
        let d = tmpdir();
        let cfg = d.join("xray/config.json");
        let input = "3\nvless\nbudi\n\n7\n10\n2\n2\nq\n";
        let mut r = Cursor::new(input.as_bytes());
        let mut out: Vec<u8> = Vec::new();
        run(&mut r, &mut out, &cfg, &d).unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("OK ditambah"), "{s}");
        let db = accounts::read_db(&d, "vless");
        assert_eq!(db.len(), 1);
        assert_eq!(db[0].user, "budi");
        assert_eq!(db[0].quota, "10");
        assert_eq!(db[0].iplimit, "2");
        // quota file in bytes + ip limit file created like addvless
        assert_eq!(
            std::fs::read_to_string(d.join("vless/budi")).unwrap().trim(),
            (10u64 * 1024 * 1024 * 1024).to_string()
        );
        assert_eq!(std::fs::read_to_string(d.join("kyt/limit/vless/ip/budi")).unwrap().trim(), "2");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn status_then_quit() {
        let d = tmpdir();
        let cfg = d.join("xray/config.json");
        let mut r = Cursor::new("1\nq\n".as_bytes());
        let mut out: Vec<u8> = Vec::new();
        run(&mut r, &mut out, &cfg, &d).unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("date:"), "{s}");
    }
}
