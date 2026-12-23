//! Account card (the message printed after creating an account, WIBU style).
//! Adapted to this server: TLS ports 443/8443, NTLS ports 80/8080/8880,
//! domain from /etc/xray/domain, ws paths /<proto> and gRPC service names.

use serde_json::json;

pub const TLS_PORTS: &str = "443,8443";
pub const NTLS_PORTS: &str = "80,8080,8880";
pub const LINE: &str = "◇━━━━━━━━━━━━━━━━━◇";
pub const SAVE_DIR: &str = "/var/www/html";

/// Standard base64 (with padding) — no external crate needed.
pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn urlenc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(b as char),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

fn vmess_link(user: &str, host: &str, port: &str, uuid: &str, net: &str, path: &str, tls: &str) -> String {
    let v = json!({
        "v": "2", "ps": user, "add": host, "port": port, "id": uuid, "aid": "0",
        "net": net, "path": path, "type": "none", "host": host, "tls": tls
    });
    format!("vmess://{}", base64(v.to_string().as_bytes()))
}

/// Names of the three links: TLS (ws), HTTP (ws, no tls), gRPC (ws? no: grpc+tls).
pub struct Links {
    pub tls: String,
    pub http: String,
    pub grpc: String,
}

pub fn links(proto: &str, user: &str, uuid: &str, host: &str) -> Links {
    let u = urlenc(user);
    match proto {
        "vmess" => Links {
            tls: vmess_link(user, host, "443", uuid, "ws", "/vmess", "tls"),
            http: vmess_link(user, host, "80", uuid, "ws", "/vmess", "none"),
            grpc: vmess_link(user, host, "443", uuid, "grpc", "vmess-grpc", "tls"),
        },
        "vless" => Links {
            tls: format!(
                "vless://{uuid}@{host}:443?encryption=none&security=tls&sni={host}&type=ws&host={host}&path=%2Fvless#{u}"
            ),
            http: format!(
                "vless://{uuid}@{host}:80?encryption=none&security=none&type=ws&host={host}&path=%2Fvless#{u}"
            ),
            grpc: format!(
                "vless://{uuid}@{host}:443?encryption=none&security=tls&sni={host}&type=grpc&serviceName=vless-grpc&mode=gun#{u}"
            ),
        },
        "trojan" => Links {
            tls: format!(
                "trojan://{uuid}@{host}:443?security=tls&sni={host}&type=ws&host={host}&path=%2Ftrojan-ws#{u}"
            ),
            http: format!(
                "trojan://{uuid}@{host}:80?security=none&type=ws&host={host}&path=%2Ftrojan-ws#{u}"
            ),
            grpc: format!(
                "trojan://{uuid}@{host}:443?security=tls&sni={host}&type=grpc&serviceName=trojan-grpc#{u}"
            ),
        },
        "shadowsocks" => {
            let cred = base64(format!("aes-128-gcm:{uuid}").as_bytes());
            Links {
                tls: format!(
                    "ss://{cred}@{host}:443?plugin=v2ray-plugin%3Btls%3Bhost%3D{host}%3Bpath%3D%2Fss-ws#{u}"
                ),
                http: format!(
                    "ss://{cred}@{host}:80?plugin=v2ray-plugin%3Bhost%3D{host}%3Bpath%3D%2Fss-ws#{u}"
                ),
                grpc: format!(
                    "ss://{cred}@{host}:443?plugin=v2ray-plugin%3Btls%3Bhost%3D{host}%3Bpath%3Dss-grpc%3Bmode%3Dgrpc#{u}"
                ),
            }
        }
        _ => Links { tls: String::new(), http: String::new(), grpc: String::new() },
    }
}

fn title(proto: &str) -> &'static str {
    match proto {
        "vmess" => "Vmess Account",
        "vless" => "Vless Account",
        "trojan" => "Trojan Account",
        "shadowsocks" => "Shadowsocks Account",
        _ => "Account",
    }
}

fn net_path(proto: &str) -> (&'static str, &'static str) {
    match proto {
        "vmess" => ("/vmess", "vmess-grpc"),
        "vless" => ("/vless", "vless-grpc"),
        "trojan" => ("/trojan-ws", "trojan-grpc"),
        "shadowsocks" => ("/ss-ws", "ss-grpc"),
        _ => ("/", ""),
    }
}

/// Render the full card (without the save URL — the caller appends it).
pub fn render(proto: &str, user: &str, uuid: &str, host: &str, exp: &str, iplimit: &str) -> String {
    render_with_save(proto, user, uuid, host, exp, iplimit, None)
}

/// Same card, with the ⟨Link Save Account⟩ block inserted before the expiry.
pub fn render_with_save(
    proto: &str,
    user: &str,
    uuid: &str,
    host: &str,
    exp: &str,
    iplimit: &str,
    save_url: Option<&str>,
) -> String {
    let (path, svc) = net_path(proto);
    let l = links(proto, user, uuid, host);
    let limit = if iplimit.trim().is_empty() || iplimit == "0" { "Unlimited".to_string() } else { format!("{iplimit} IP") };
    let cred_label = if proto == "vmess" || proto == "vless" { "UUID" } else { "Password" };
    let mut s = String::new();
    let p = &mut s;
    use std::fmt::Write as _;
    let _ = writeln!(p, "{LINE}");
    let _ = writeln!(p, "      ⟨{}⟩", title(proto));
    let _ = writeln!(p, "{LINE}");
    let _ = writeln!(p, "» Server: 🇮🇩 Indonesia");
    let _ = writeln!(p, "» Tipe Paket: 📱 Reguler");
    let _ = writeln!(p, "» Limit Login : {limit}");
    let _ = writeln!(p, "» Remarks : {user}");
    let _ = writeln!(p, "» Host Server : {host}");
    let _ = writeln!(p, "» Port TLS    : {TLS_PORTS}");
    let _ = writeln!(p, "» Port NTLS   : {NTLS_PORTS}");
    let _ = writeln!(p, "» {cred_label}    : {uuid}");
    if proto == "shadowsocks" {
        let _ = writeln!(p, "» Method      : aes-128-gcm");
    }
    let _ = writeln!(p, "» NetWork     : (WS) or (gRPC)");
    let _ = writeln!(p, "» Path        : {path}");
    let _ = writeln!(p, "» ServiceName : {svc}");
    let _ = writeln!(p, "{LINE}");
    let _ = writeln!(p, "» URL TLS    :");
    let _ = writeln!(p, "{}", l.tls);
    let _ = writeln!(p, "{LINE}");
    let _ = writeln!(p, "» URL HTTP    :");
    let _ = writeln!(p, "{}", l.http);
    let _ = writeln!(p, "{LINE}");
    let _ = writeln!(p, "» URL gRPC   : ");
    let _ = writeln!(p, "{}", l.grpc);
    if let Some(url) = save_url {
        let _ = writeln!(p, "{LINE}");
        let _ = writeln!(p, "⟨Link Save Account⟩");
        let _ = writeln!(p, "{url}");
    }
    let _ = writeln!(p, "{LINE}");
    let _ = writeln!(p, "» Expired Until: {exp}");
    let _ = writeln!(p, "{LINE}");
    s
}

/// Save the card into the web root and return its https URL (port 81).
pub fn save(www_dir: &str, proto: &str, user: &str, host: &str, card: &str) -> Result<String, String> {
    let name = format!("{proto}-{user}.txt");
    let dir = std::path::Path::new(www_dir);
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let file = dir.join(&name);
    std::fs::write(&file, card).map_err(|e| format!("tulis {}: {e}", file.display()))?;
    Ok(format!("https://{host}:81/{name}"))
}


/// Look up the freshly added account, render its card, write it to the web
/// root and print everything (card + link-save URL) to `w`.
pub fn print_after_add<W: std::io::Write>(
    w: &mut W,
    db_dir: &std::path::Path,
    proto: &str,
    user: &str,
    host: &str,
    www_dir: &str,
) -> Result<(), String> {
    let e = crate::accounts::read_db(db_dir, proto)
        .into_iter()
        .find(|e| e.user == user)
        .ok_or_else(|| format!("user {user} tidak ada di db {proto}"))?;
    let bare = render(proto, user, &e.uuid, host, &e.exp, &e.iplimit);
    let url = save(www_dir, proto, user, host, &render(proto, user, &e.uuid, host, &e.exp, &e.iplimit))?;
    let full = render_with_save(proto, user, &e.uuid, host, &e.exp, &e.iplimit, Some(&url));
    let _ = bare;
    write!(w, "{full}").map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_works() {
        assert_eq!(base64(b"hello"), "aGVsbG8=");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
    }

    #[test]
    fn vmess_card_fields() {
        let c = render("vmess", "Denji", "dc662902-591f-40fb-b061-1650b958dc45", "indo.rantangcihuy.web.id", "2027-01-22", "4");
        for n in [
            "⟨Vmess Account⟩",
            "» Limit Login : 4 IP",
            "» Remarks : Denji",
            "» Host Server : indo.rantangcihuy.web.id",
            "» Port TLS    : 443,8443",
            "» Port NTLS   : 80,8080,8880",
            "» UUID    : dc662902-591f-40fb-b061-1650b958dc45",
            "» Path        : /vmess",
            "» ServiceName : vmess-grpc",
            "» URL TLS    :",
            "» URL HTTP    :",
            "» URL gRPC   :",
            "» Expired Until: 2027-01-22",
        ] {
            assert!(c.contains(n), "missing {n:?} in:\n{c}");
        }
        // vmess links decode to JSON with matching host/port/net
        let tls_line = c.lines().find(|l| l.starts_with("vmess://")).unwrap();
        let raw = tls_line.trim_start_matches("vmess://");
        // decode base64
        let dec = decode_b64(raw);
        let v: serde_json::Value = serde_json::from_str(&dec).unwrap();
        assert_eq!(v["add"], "indo.rantangcihuy.web.id");
        assert_eq!(v["port"], "443");
        assert_eq!(v["net"], "ws");
        assert_eq!(v["tls"], "tls");
        assert_eq!(v["id"], "dc662902-591f-40fb-b061-1650b958dc45");
    }

    #[test]
    fn vless_and_ss_links() {
        let l = links("vless", "budi", "UUID-1", "example.id");
        assert!(l.tls.starts_with("vless://UUID-1@example.id:443?"));
        assert!(l.tls.contains("path=%2Fvless"));
        assert!(l.grpc.contains("serviceName=vless-grpc"));
        assert!(l.http.contains("security=none"));
        let s = links("shadowsocks", "budi", "PW", "example.id");
        assert!(s.tls.starts_with("ss://"));
        assert!(s.tls.contains("plugin=v2ray-plugin"));
    }

    #[test]
    fn saves_to_www() {
        let d = std::env::temp_dir().join(format!("vpnctl-www-{}", std::process::id()));
        let url = save(&d.to_string_lossy(), "vmess", "Denji", "example.id", "card-body").unwrap();
        assert_eq!(url, "https://example.id:81/vmess-Denji.txt");
        assert_eq!(std::fs::read_to_string(d.join("vmess-Denji.txt")).unwrap(), "card-body");
        let _ = std::fs::remove_dir_all(&d);
    }

    fn decode_b64(s: &str) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        let mut buf = 0u32;
        let mut bits = 0u32;
        for c in s.bytes() {
            if c == b'=' {
                break;
            }
            let Some(i) = T.iter().position(|&x| x == c) else { continue };
            buf = (buf << 6) | i as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buf >> bits) as u8);
            }
        }
        String::from_utf8_lossy(&out).to_string()
    }
}
