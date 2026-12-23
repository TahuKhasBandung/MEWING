//! `vpnctl install` — Rust port of the early stage of `main.sh`:
//! dependencies, directories/DB files, Xray core + geo data, config templates
//! (haproxy/nginx/xray), TLS cert, systemd unit and the `menu` wrapper.
//!
//! Idempotent: existing files are skipped unless `--force` (config/haproxy/
//! nginx/cert are backed up before overwrite).

use crate::{parse_xray, strip_hash_comments, sysinfo};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

pub const DEFAULT_REPO: &str = "https://raw.githubusercontent.com/TahuKhasBandung/MEWING/main/";

pub struct Opts {
    pub domain: Option<String>,
    pub no_apt: bool,
    pub acme: bool,
    pub force: bool,
    pub repo: String,
    pub dry_run: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Opts { domain: None, no_apt: false, acme: false, force: false, repo: DEFAULT_REPO.into(), dry_run: false }
    }
}

fn log(ok: bool, what: &str, detail: &str) {
    println!("[{}] {:<34} {}", if ok { " OK " } else { "SKIP" }, what, detail);
}

fn sh(prog: &str, args: &[&str]) -> bool {
    Command::new(prog).args(args).status().map(|s| s.success()).unwrap_or(false)
}

fn sh_out(prog: &str, args: &[&str]) -> String {
    Command::new(prog)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

fn fetch(url: &str, dest: &Path) -> bool {
    if let Some(p) = dest.parent() {
        let _ = fs::create_dir_all(p);
    }
    Command::new("curl")
        .args(["-sL", "--max-time", "120", "-o", &dest.to_string_lossy(), url])
        .status()
        .map(|s| s.success() && fs::metadata(dest).map(|m| m.len() > 0).unwrap_or(false))
        .unwrap_or(false)
}

fn backup(path: &Path) {
    if path.exists() {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let b = path.with_extension(format!(
            "{}.bak-{secs}",
            path.extension().and_then(|e| e.to_str()).unwrap_or("")
        ));
        let _ = fs::copy(path, b);
    }
}

fn write_file(path: &Path, content: &str, force: bool, dry: bool) -> Result<bool, String> {
    if path.exists() && !force {
        return Ok(false);
    }
    if dry {
        return Ok(true);
    }
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    backup(path);
    fs::write(path, content).map_err(|e| format!("tulis {}: {e}", path.display()))?;
    Ok(true)
}

/// Points of the xray config the installer normalises (same fix as the live
/// server: valid outbounds + api routing + stats + domain placeholders).
pub fn normalise_config(cfg: &mut Value, domain: &str) {
    cfg["api"] = json!({ "tag": "api", "services": ["HandlerService", "LoggerService", "StatsService"] });
    cfg["stats"] = json!({});
    cfg["outbounds"] = json!([
        { "tag": "direct", "protocol": "freedom", "settings": {} },
        { "tag": "blocked", "protocol": "blackhole", "settings": {} }
    ]);
    cfg["routing"] = json!({
        "domainStrategy": "AsIs",
        "rules": [ { "type": "field", "inboundTag": ["api"], "outboundTag": "api" } ]
    });
    if let Some(inb) = cfg.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
        for i in inb {
            if let Some(s) = i.get_mut("streamSettings") {
                let txt = s.to_string().replace('"', "\\\"");
                if txt.contains("xxx") {
                    if let Some(strm) = s.as_object_mut() {
                        let fixed: serde_json::Map<String, Value> = strm
                            .iter()
                            .map(|(k, v)| {
                                let t = v.to_string().replace("xxx", domain);
                                (k.clone(), serde_json::from_str(&t).unwrap_or(v.clone()))
                            })
                            .collect();
                        *strm = fixed;
                    }
                }
            }
        }
    }
    // domain placeholders anywhere else
    let txt = cfg.to_string().replace("xxx", domain);
    if let Ok(v) = serde_json::from_str::<Value>(&txt) {
        *cfg = v;
    }
}

pub fn xray_unit() -> &'static str {
    "[Unit]
Description=Xray Service
Documentation=https://github.com
After=network.target nss-lookup.target

[Service]
User=www-data
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=/usr/local/bin/xray run -config /etc/xray/config.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
"
}

pub const PROFILE_BLOCK: &str = r#"
# Auto buka menu vpnctl saat login SSH interaktif (sekali per sesi)
if [ -t 1 ] && [ -n "$SSH_CONNECTION" ] && [ -z "$VPNCTL_MENU_SHOWN" ]; then
    export VPNCTL_MENU_SHOWN=1
    case "$-" in
      *i*) /usr/local/sbin/menu ;;
    esac
fi
"#;

pub fn run(o: &Opts) {
    // 0. root + domain
    if !o.dry_run && sh_out("id", &["-u"]).trim() != "0" {
        eprintln!("install harus dijalankan sebagai root");
        std::process::exit(1);
    }
    let domain = o
        .domain
        .clone()
        .or_else(|| fs::read_to_string("/etc/xray/domain").ok().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            eprintln!("domain belum ada: pakai --domain <host>");
            std::process::exit(2);
        });
    println!("== vpnctl install (domain: {domain}) ==");

    // 1. packages
    if o.no_apt {
        log(false, "paket apt", "dilewati (--no-apt)");
    } else if o.dry_run {
        log(true, "paket apt", "akan install haproxy nginx curl wget unzip jq openssl socat cron dropbear");
    } else {
        let ok = sh("apt-get", &["update", "-y"])
            && sh(
                "apt-get",
                &[
                    "install", "-y", "--no-install-recommends", "haproxy", "nginx", "curl", "wget", "unzip", "jq",
                    "openssl", "socat", "cron", "net-tools", "dropbear", "iptables",
                ],
            );
        log(ok, "paket apt", "haproxy nginx curl wget unzip jq openssl socat cron dropbear");
    }

    // 2. directories + db files
    let mut dirs_ok = true;
    let dirs = [
        "/etc/xray", "/var/log/xray", "/var/www/html", "/usr/local/share/xray", "/etc/bot", "/etc/vmess", "/etc/vless",
        "/etc/trojan", "/etc/shadowsocks", "/etc/ssh", "/etc/kyt/limit/vmess/ip", "/etc/kyt/limit/vless/ip",
        "/etc/kyt/limit/trojan/ip", "/etc/kyt/limit/ssh/ip", "/etc/limit/vmess", "/etc/limit/vless", "/etc/limit/trojan",
        "/etc/limit/ssh", "/etc/user-create", "/run/xray",
    ];
    if !o.dry_run {
        for d in dirs {
            if let Err(e) = fs::create_dir_all(d) {
                dirs_ok = false;
                eprintln!("mkdir {d}: {e}");
            }
        }
        let _ = fs::write("/etc/xray/ipvps", sh_out("curl", &["-s", "--max-time", "5", "https://ifconfig.me"]));
        for (p, marker) in [
            ("/etc/vmess/.vmess.db", true),
            ("/etc/vless/.vless.db", true),
            ("/etc/trojan/.trojan.db", true),
            ("/etc/shadowsocks/.shadowsocks.db", true),
            ("/etc/ssh/.ssh.db", true),
            ("/etc/bot/.bot.db", false),
        ] {
            if !Path::new(p).exists() {
                let _ = fs::write(p, if marker { "& plughin Account\n" } else { "" });
            }
        }
        let _ = fs::write("/var/log/xray/access.log", fs::read("/var/log/xray/access.log").unwrap_or_default());
        let _ = fs::write("/var/log/xray/error.log", fs::read("/var/log/xray/error.log").unwrap_or_default());
        let _ = sh("chown", &["-R", "www-data:www-data", "/var/log/xray"]);
        let _ = sh("chown", &["www-data:www-data", "/run/xray"]);
    }
    log(dirs_ok, "direktori + database", "20 folder, db .vmess/.vless/.trojan/.ssh/.bot");

    // 3. xray binary + geo data
    if Path::new("/usr/local/bin/xray").exists() && !o.force {
        log(false, "xray core", "sudah ada di /usr/local/bin/xray");
    } else if o.dry_run {
        log(true, "xray core", "akan unduh Xray-linux-64.zip (latest)");
    } else {
        let zip = "/tmp/xray-install.zip";
        let ok = fetch("https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip", Path::new(zip))
            && sh("unzip", &["-o", zip, "xray", "-d", "/usr/local/bin"])
            && sh("chmod", &["755", "/usr/local/bin/xray"]);
        let _ = fs::remove_file(zip);
        log(ok, "xray core", "Xray-linux-64.zip → /usr/local/bin/xray");
    }
    if Path::new("/usr/local/share/xray/geoip.dat").exists() && !o.force {
        log(false, "geoip/geosite", "sudah ada");
    } else if o.dry_run {
        log(true, "geoip/geosite", "akan unduh Loyalsoldier geoip.dat + geosite.dat");
    } else {
        let base = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/latest/";
        let ok = fetch(&format!("{base}geoip.dat"), Path::new("/usr/local/share/xray/geoip.dat"))
            && fetch(&format!("{base}geosite.dat"), Path::new("/usr/local/share/xray/geosite.dat"));
        log(ok, "geoip/geosite", "Loyalsoldier → /usr/local/share/xray/");
    }

    // 4. configs from repo (xxx -> domain)
    let cfg_path = Path::new("/etc/xray/config.json");
    if cfg_path.exists() && !o.force {
        log(false, "config xray", "sudah ada (pakai --force untuk regenerate)");
    } else if o.dry_run {
        log(true, "config xray", "akan ambil config/config.json repo + normalise");
    } else {
        let tmp = "/tmp/vpnctl-config.json";
        let ok = fetch(&format!("{}config/config.json", o.repo), Path::new(tmp))
            && match fs::read_to_string(tmp) {
                Ok(t) => {
                    let strict = strip_hash_comments(&t);
                    match parse_xray(&strict) {
                        Ok(mut v) => {
                            normalise_config(&mut v, &domain);
                            write_file(cfg_path, &serde_json::to_string_pretty(&v).unwrap(), o.force, false)
                                .map(|_| true)
                                .unwrap_or(false)
                        }
                        Err(_) => false,
                    }
                }
                Err(_) => false,
            };
        let _ = fs::remove_file(tmp);
        log(ok, "config xray", "/etc/xray/config.json (JSON ketat, api+stats, 9 inbound)");
    }
    if let Ok(w) = write_file(Path::new("/etc/xray/domain"), &format!("{domain}\n"), o.force, o.dry_run) {
        log(w, "domain", &format!("/etc/xray/domain = {domain}"));
    }

    for (remote, local, what) in [
        ("config/haproxy.cfg", "/etc/haproxy/haproxy.cfg", "haproxy.cfg"),
        ("config/nginx.conf", "/etc/nginx/nginx.conf", "nginx.conf"),
        ("config/xray.conf", "/etc/nginx/conf.d/xray.conf", "xray.conf"),
    ] {
        let dest = Path::new(local);
        if dest.exists() && !o.force {
            log(false, what, "sudah ada");
            continue;
        }
        if o.dry_run {
            log(true, what, &format!("akan unduh {remote} → {local}"));
            continue;
        }
        let tmp = format!("/tmp/vpnctl-{}", what);
        let ok = fetch(&format!("{}{remote}", o.repo), Path::new(&tmp))
            && fs::read_to_string(&tmp)
                .map(|t| {
                    let fixed = t.replace("xxx", &domain);
                    write_file(dest, &fixed, o.force, false).unwrap_or(false)
                })
                .unwrap_or(false);
        let _ = fs::remove_file(&tmp);
        log(ok, what, &format!("{remote} → {local} (xxx={domain})"));
    }

    // 5. certificate (self-signed default, --acme optional)
    let crt = Path::new("/etc/xray/xray.crt");
    let key = Path::new("/etc/xray/xray.key");
    if crt.exists() && key.exists() && !o.force {
        log(false, "sertifikat TLS", "sudah ada");
    } else if o.dry_run {
        log(true, "sertifikat TLS", "akan buat self-signed (atau acme kalau --acme)");
    } else {
        let acme = "/root/.acme.sh/acme.sh";
        let mut done = false;
        if o.acme && Path::new(acme).exists() {
            done = sh(
                acme,
                &["--issue", "-d", &domain, "--standalone", "-k", "ec-256", "--force"],
            ) && sh(
                acme,
                &[
                    "--installcert", "-d", &domain, "--fullchainpath", "/etc/xray/xray.crt", "--keypath",
                    "/etc/xray/xray.key", "--ecc",
                ],
            );
        }
        if !done {
            done = sh(
                "openssl",
                &[
                    "req", "-x509", "-nodes", "-days", "3650", "-newkey", "rsa:2048", "-keyout",
                    "/etc/xray/xray.key", "-out", "/etc/xray/xray.crt", "-subj",
                    &format!("/C=ID/ST=West Java/L=Bandung/O=MEWING VPN/CN={domain}"),
                ],
            );
        }
        let _ = sh("chmod", &["600", "/etc/xray/xray.key"]);
        let pem_ok = done
            && fs::read("/etc/xray/xray.crt")
                .and_then(|c| fs::read("/etc/xray/xray.key").map(|k| [c, k].concat()))
                .map(|both| {
                    let _ = fs::write("/etc/haproxy/hap.pem", both);
                    let _ = sh("chmod", &["600", "/etc/haproxy/hap.pem"]);
                    true
                })
                .unwrap_or(false);
        log(pem_ok, "sertifikat TLS", "xray.crt/key + /etc/haproxy/hap.pem");
    }

    // 6. xray systemd unit + services
    match write_file(Path::new("/etc/systemd/system/xray.service"), xray_unit(), true, o.dry_run) {
        Ok(_) => log(true, "systemd xray.service", "ditulis"),
        Err(e) => log(false, "systemd xray.service", &e),
    }
    if o.dry_run {
        log(true, "enable services", "systemctl enable --now xray nginx haproxy cron");
    } else {
        let _ = sh("systemctl", &["daemon-reload"]);
        let ok = sh("systemctl", &["enable", "--now", "xray"])
            && sh("systemctl", &["enable", "--now", "nginx"])
            && sh("systemctl", &["enable", "--now", "haproxy"]);
        log(ok, "enable services", "xray, nginx, haproxy");
    }

    // 7. menu wrapper + profile auto-menu
    let wrapper = "#!/bin/sh\nexec /usr/local/bin/vpnctl menu \"$@\"\n";
    if let Ok(w) = write_file(Path::new("/usr/local/sbin/menu"), wrapper, false, o.dry_run) {
        if !o.dry_run {
            let _ = sh("chmod", &["755", "/usr/local/sbin/menu"]);
            let _ = std::os::unix::fs::symlink("/usr/local/sbin/menu", "/usr/bin/menu");
        }
        log(w, "wrapper menu", "/usr/local/sbin/menu + /usr/bin/menu");
    }
    let profile = "/root/.profile";
    let has_block = fs::read_to_string(profile).map(|t| t.contains("VPNCTL_MENU_SHOWN")).unwrap_or(false);
    if has_block {
        log(false, "auto menu login", "/root/.profile sudah berisi blok");
    } else if o.dry_run {
        log(true, "auto menu login", "akan tambah blok ke /root/.profile");
    } else {
        let ok = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(profile)
            .and_then(|mut f| std::io::Write::write_all(&mut f, PROFILE_BLOCK.as_bytes()))
            .is_ok();
        log(ok, "auto menu login", "/root/.profile");
    }

    // 8. optional timers (limit/quota/expire)
    if !o.dry_run {
        for t in ["vpnctl-limit.timer", "vpnctl-quota.timer", "vpnctl-expire.timer"] {
            if Path::new(&format!("/etc/systemd/system/{t}")).exists() {
                let _ = sh("systemctl", &["enable", "--now", t]);
            }
        }
    }

    let g = sysinfo::geo(Path::new("/var/lib/vpnctl"));
    println!("\nSelesai. Domain {domain} · IP {} · menu: ketik `menu`", g.ip);
    println!("Catatan: cert self-signed → klien pakai link TLS butuh allow-insecure; jalankan `vpnctl install --acme` untuk Let's Encrypt.");
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalises_config_and_replaces_placeholders() {
        let mut cfg = json!({
            "inbounds": [
                {"port": 10001, "protocol": "vless", "settings": {"clients": []},
                 "streamSettings": {"network": "ws", "wsSettings": {"headers": {"Host": "xxx"}}}}
            ],
            "outbounds": [{"protocol": "freedom"}],
            "routing": {"rules": [{"outboundTag": "ghost"}]}
        });
        normalise_config(&mut cfg, "example.id");
        assert_eq!(cfg["api"]["tag"], "api");
        assert!(cfg["stats"].is_object());
        assert_eq!(cfg["outbounds"][0]["tag"], "direct");
        assert_eq!(cfg["outbounds"][1]["tag"], "blocked");
        assert_eq!(cfg["routing"]["rules"][0]["outboundTag"], "api");
        assert_eq!(cfg["inbounds"][0]["streamSettings"]["wsSettings"]["headers"]["Host"], "example.id");
    }

    #[test]
    fn unit_and_profile_have_expected_lines() {
        assert!(xray_unit().contains("ExecStart=/usr/local/bin/xray run -config /etc/xray/config.json"));
        assert!(xray_unit().contains("Restart=on-failure"));
        assert!(PROFILE_BLOCK.contains("VPNCTL_MENU_SHOWN"));
        assert!(PROFILE_BLOCK.contains("/usr/local/sbin/menu"));
    }

    #[test]
    fn write_file_skips_existing_without_force() {
        let d = std::env::temp_dir().join(format!("vpnctl-inst-{}", std::process::id()));
        let p = d.join("a.conf");
        assert!(write_file(&p, "one", false, false).unwrap());
        assert!(!write_file(&p, "two", false, false).unwrap());
        assert_eq!(fs::read_to_string(&p).unwrap(), "one");
        assert!(write_file(&p, "two", true, false).unwrap());
        assert_eq!(fs::read_to_string(&p).unwrap(), "two");
        // backup created next to it
        let baks: Vec<_> = fs::read_dir(&d).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains("bak-")).collect();
        assert!(!baks.is_empty());
        let _ = fs::remove_dir_all(&d);
    }
}
