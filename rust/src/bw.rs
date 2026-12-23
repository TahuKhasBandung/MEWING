//! Bandwidth accounting for the dashboard panel.
//!
//! Xray's stats API only exposes counters since the last restart, so we keep
//! a small state file (/var/lib/vpnctl/bw.json) with the accumulated totals
//! and per-day/per-month usage, updated every time the menu/CLI samples it.

use crate::accounts;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Default, Clone, PartialEq)]
pub struct BwState {
    pub raw: u64,          // last raw counter read from xray
    pub total: u64,        // accumulated since we started tracking
    pub day: String,       // current WIB date YYYY-MM-DD
    pub day_usage: u64,
    pub month: String,     // YYYY-MM
    pub month_usage: u64,
    pub days: BTreeMap<String, u64>, // finished days: date -> usage
}

pub fn wib_today() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    accounts::civil_from_days(((secs + 7 * 3600) / 86400) as i64)
}

pub fn yesterday(date: &str) -> String {
    // YYYY-MM-DD -> previous day via days-from-civil
    let p: Vec<i64> = date.split('-').filter_map(|x| x.parse().ok()).collect();
    if p.len() != 3 {
        return String::new();
    }
    let (y, m, d) = (p[0], p[1], p[2]);
    let y0 = if m <= 2 { y - 1 } else { y };
    let era = if y0 >= 0 { y0 } else { y0 - 399 } / 400;
    let yoe = y0 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    accounts::civil_from_days(days - 1)
}

impl BwState {
    pub fn load(path: &Path) -> BwState {
        let Ok(t) = fs::read_to_string(path) else { return BwState::default() };
        let Ok(v) = serde_json::from_str::<Value>(&t) else { return BwState::default() };
        let mut st = BwState {
            raw: v["raw"].as_u64().unwrap_or(0),
            total: v["total"].as_u64().unwrap_or(0),
            day: v["day"].as_str().unwrap_or("").to_string(),
            day_usage: v["day_usage"].as_u64().unwrap_or(0),
            month: v["month"].as_str().unwrap_or("").to_string(),
            month_usage: v["month_usage"].as_u64().unwrap_or(0),
            days: BTreeMap::new(),
        };
        if let Some(obj) = v["days"].as_object() {
            for (k, val) in obj {
                if let Some(n) = val.as_u64() {
                    st.days.insert(k.clone(), n);
                }
            }
        }
        st
    }

    pub fn save(&self, path: &Path) {
        let mut days = serde_json::Map::new();
        for (k, v) in &self.days {
            days.insert(k.clone(), Value::from(*v));
        }
        let v = serde_json::json!({
            "raw": self.raw, "total": self.total,
            "day": self.day, "day_usage": self.day_usage,
            "month": self.month, "month_usage": self.month_usage,
            "days": Value::Object(days),
        });
        if let Some(p) = path.parent() {
            let _ = fs::create_dir_all(p);
        }
        let _ = fs::write(path, serde_json::to_string_pretty(&v).unwrap_or_default());
    }

    /// Fold a new raw counter sample into the state.
    pub fn fold(&mut self, raw: u64, today: &str) {
        let month = &today[..today.len().min(7)];
        if self.day.is_empty() {
            self.day = today.to_string();
        }
        if self.month.is_empty() {
            self.month = month.to_string();
        }
        if self.month != month {
            self.month = month.to_string();
            self.month_usage = 0;
        }
        if self.day != today {
            self.days.insert(self.day.clone(), self.day_usage);
            self.day = today.to_string();
            self.day_usage = 0;
        }
        // a smaller counter means xray restarted and reset its stats
        let delta = if raw >= self.raw { raw - self.raw } else { raw };
        self.raw = raw;
        self.total += delta;
        self.day_usage += delta;
        self.month_usage += delta;
    }

    pub fn yesterday_usage(&self, today: &str) -> u64 {
        let y = yesterday(today);
        *self.days.get(&y).unwrap_or(&0)
    }
}

/// Sum uplink+downlink counters from `xray api statsquery` JSON output.
pub fn parse_stats(text: &str) -> u64 {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return 0 };
    let mut sum = 0u64;
    if let Some(arr) = v["stat"].as_array() {
        for s in arr {
            let name = s["name"].as_str().unwrap_or("");
            if name.contains("traffic") {
                sum += s["value"].as_u64().unwrap_or_else(|| s["value"].as_f64().unwrap_or(0.0) as u64);
            }
        }
    }
    sum
}

/// Ask the local xray API for the current traffic total (0 if unavailable).
pub fn fetch_raw(bin: &str, api: &str) -> u64 {
    let out = std::process::Command::new(bin)
        .args(["api", "statsquery", "-s", api])
        .output();
    match out {
        Ok(o) => parse_stats(&String::from_utf8_lossy(&o.stdout)),
        Err(_) => 0,
    }
}

pub fn human(bytes: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut x = bytes as f64;
    let mut i = 0;
    while x >= 1024.0 && i < 4 {
        x /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{x:.2} {}", U[i])
    }
}

/// Sample xray and update the state file; returns the fresh state.
pub fn sample(state_file: &Path, bin: &str, api: &str) -> BwState {
    let raw = fetch_raw(bin, api);
    let today = wib_today();
    let mut st = BwState::load(state_file);
    st.fold(raw, &today);
    st.save(state_file);
    st
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_days_and_restarts() {
        let mut st = BwState::default();
        st.fold(100, "2026-12-22");
        st.fold(150, "2026-12-22");
        assert_eq!(st.day_usage, 150);
        st.fold(200, "2026-12-23"); // new day
        assert_eq!(st.day_usage, 50);
        assert_eq!(st.total, 200);
        assert_eq!(st.yesterday_usage("2026-12-23"), 150);
        // restart: counter drops to 30, we add 30 (not 200-30)
        st.fold(30, "2026-12-23");
        assert_eq!(st.total, 230);
        assert_eq!(st.day_usage, 80);
        assert_eq!(st.yesterday_usage("2026-12-23"), 150);
    }

    #[test]
    fn month_and_dates() {
        assert_eq!(yesterday("2026-01-01"), "2025-12-31");
        assert_eq!(yesterday("2026-03-01"), "2026-02-28");
        let mut st = BwState::default();
        st.fold(10, "2026-11-30");
        st.fold(20, "2026-12-01");
        assert_eq!(st.month, "2026-12");
        assert_eq!(st.month_usage, 10);
        assert_eq!(st.yesterday_usage("2026-12-01"), 10);
        assert_eq!(human(1024), "1.00 KiB");
        assert_eq!(human(1536 * 1024 * 1024), "1.50 GiB");
    }

    #[test]
    fn parses_stats_json() {
        let j = r#"{"stat":[
            {"name":"inbound>>>vless>>>traffic>>>uplink","value":100},
            {"name":"inbound>>>vless>>>traffic>>>downlink","value":900},
            {"name":"inbound>>>api>>>traffic>>>downlink","value":50}
        ]}"#;
        assert_eq!(parse_stats(j), 1050);
        assert_eq!(parse_stats("not json"), 0);
    }

    #[test]
    fn state_roundtrip() {
        let p = std::env::temp_dir().join(format!("vpnctl-bw-{}.json", std::process::id()));
        let mut st = BwState::default();
        st.fold(500, "2026-12-23");
        st.save(&p);
        let back = BwState::load(&p);
        assert_eq!(back, st);
        let _ = fs::remove_file(&p);
    }
}
