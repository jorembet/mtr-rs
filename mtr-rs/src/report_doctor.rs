use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use chrono::Local;

use crate::asn::AsnCache;
use crate::dig::detect_system_dns;
use crate::probe::{detect_backend, BackendKind};
use crate::stats::{detect_local_ip, get_local_hostname, DnsCache, MtrState};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "")
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn build_text_report(state: &MtrState, dns: &DnsCache, asn: &AsnCache, wide: bool) -> String {
    let visible = state.visible_hops();
    let ts = Local::now().format("%Y-%m-%dT%H:%M:%S%:z").to_string();
    let mut out = String::new();
    out.push_str(&format!(
        "Start: {}  [mtr-rs v{} | {} -> {} ({}) | backend: {} | cycles: {}]\n",
        ts,
        VERSION,
        state.local_host,
        state.target_host,
        state.target_ip,
        state.backend_name,
        state.cycles
    ));

    let host_w = if wide { 42 } else { 28 };
    let asn_hdr = if state.show_asn { "ASN       " } else { "" };
    out.push_str(&format!(
        "{:<4} {}{:<width$} {:>6} {:>4} {:>4} {:>6} {:>6} {:>6} {:>6} {:>6} {:>6} {:>6} {:>6} {:>6}  {}\n",
        "HOP",
        asn_hdr,
        "HOST",
        "Loss%",
        "Snt",
        "Rcv",
        "Last",
        "Avg",
        "EMA",
        "Best",
        "Wrst",
        "StDev",
        "Jint",
        "Javg",
        "Jmax",
        "SPARKLINE",
        width = host_w
    ));

    for hop in &state.hops[..visible] {
        let host = match hop.addr {
            Some(ip) => dns.display_host_formatted(ip, state.resolve_dns, state.show_ips),
            None => "???".to_string(),
        };
        let host_disp = if !wide && host.len() > host_w {
            format!("{}…", &host[..host_w.saturating_sub(1)])
        } else {
            host
        };
        let asn_col = if state.show_asn {
            match hop.addr {
                Some(ip) => format!("{:<9} ", asn.lookup(ip)),
                None => format!("{:<9} ", "???"),
            }
        } else {
            String::new()
        };

        out.push_str(&format!(
            "{:>2}.  {}{:<width$} {:>5.1}% {:>4} {:>4} {:>6.1} {:>6.1} {:>6.1} {:>6.1} {:>6.1} {:>6.1} {:>6.1} {:>6.1} {:>6.1}  {}\n",
            hop.ttl,
            asn_col,
            host_disp,
            hop.loss_pct(),
            hop.sent,
            hop.received,
            hop.last_ms.unwrap_or(0.0),
            hop.avg_ms().unwrap_or(0.0),
            hop.ema_ms.unwrap_or(0.0),
            hop.best_ms.unwrap_or(0.0),
            hop.worst_ms.unwrap_or(0.0),
            hop.stdev_ms().unwrap_or(0.0),
            hop.jitter_last_ms.unwrap_or(0.0),
            hop.jitter_avg_ms().unwrap_or(0.0),
            hop.jitter_max_ms.unwrap_or(0.0),
            hop.sparkline_unicode(16),
            width = host_w
        ));
    }
    out
}

pub fn build_csv_report(state: &MtrState, dns: &DnsCache, asn: &AsnCache) -> String {
    let visible = state.visible_hops();
    let mut out = String::from(
        "Hop,ASN,Host,IP,Loss%,Sent,Recv,Last_ms,Avg_ms,EMA_ms,Best_ms,Worst_ms,StDev_ms,Jint_ms,Javg_ms,Jmax_ms,Sparkline\n",
    );
    for hop in &state.hops[..visible] {
        let (asn_s, host, ip_s) = match hop.addr {
            Some(ip) => (
                asn.lookup(ip),
                dns.display_host_formatted(ip, state.resolve_dns, state.show_ips),
                ip.to_string(),
            ),
            None => ("???".into(), "???".into(), "".into()),
        };
        out.push_str(&format!(
            "{},{},\"{}\",{},{:.1},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},\"{}\"\n",
            hop.ttl,
            asn_s,
            host.replace('"', "\"\""),
            ip_s,
            hop.loss_pct(),
            hop.sent,
            hop.received,
            hop.last_ms.unwrap_or(0.0),
            hop.avg_ms().unwrap_or(0.0),
            hop.ema_ms.unwrap_or(0.0),
            hop.best_ms.unwrap_or(0.0),
            hop.worst_ms.unwrap_or(0.0),
            hop.stdev_ms().unwrap_or(0.0),
            hop.jitter_last_ms.unwrap_or(0.0),
            hop.jitter_avg_ms().unwrap_or(0.0),
            hop.jitter_max_ms.unwrap_or(0.0),
            hop.sparkline_unicode(20)
        ));
    }
    out
}

pub fn build_json_report(state: &MtrState, dns: &DnsCache, asn: &AsnCache) -> String {
    let visible = state.visible_hops();
    let ts = Local::now().format("%Y-%m-%dT%H:%M:%S%:z").to_string();
    let mut out = String::from("{\n");
    out.push_str(&format!("  \"tool\": \"mtr-rs {}\",\n", VERSION));
    out.push_str(&format!("  \"timestamp\": \"{}\",\n", ts));
    out.push_str(&format!("  \"source_host\": \"{}\",\n", json_escape(&state.local_host)));
    out.push_str(&format!("  \"source_ip\": \"{}\",\n", json_escape(&state.local_ip)));
    out.push_str(&format!("  \"target_host\": \"{}\",\n", json_escape(&state.target_host)));
    out.push_str(&format!("  \"target_ip\": \"{}\",\n", state.target_ip));
    out.push_str(&format!("  \"backend\": \"{}\",\n", json_escape(&state.backend_name)));
    out.push_str(&format!("  \"cycles\": {},\n", state.cycles));
    out.push_str("  \"hops\": [\n");

    for (idx, hop) in state.hops[..visible].iter().enumerate() {
        let (asn_s, host, ip_s) = match hop.addr {
            Some(ip) => (
                asn.lookup(ip),
                dns.display_host_formatted(ip, state.resolve_dns, state.show_ips),
                ip.to_string(),
            ),
            None => ("???".into(), "???".into(), "".into()),
        };
        let spark = hop.sparkline_unicode(24);
        out.push_str(&format!(
            "    {{\n\
      \"ttl\": {},\n\
      \"asn\": \"{}\",\n\
      \"host\": \"{}\",\n\
      \"ip\": \"{}\",\n\
      \"loss_pct\": {:.2},\n\
      \"sent\": {},\n\
      \"received\": {},\n\
      \"last_ms\": {:.2},\n\
      \"avg_ms\": {:.2},\n\
      \"ema_ms\": {:.2},\n\
      \"best_ms\": {:.2},\n\
      \"worst_ms\": {:.2},\n\
      \"stdev_ms\": {:.2},\n\
      \"jint_ms\": {:.2},\n\
      \"javg_ms\": {:.2},\n\
      \"jmax_ms\": {:.2},\n\
      \"sparkline\": \"{}\"\n\
    }}{}\n",
            hop.ttl,
            json_escape(&asn_s),
            json_escape(&host),
            json_escape(&ip_s),
            hop.loss_pct(),
            hop.sent,
            hop.received,
            hop.last_ms.unwrap_or(0.0),
            hop.avg_ms().unwrap_or(0.0),
            hop.ema_ms.unwrap_or(0.0),
            hop.best_ms.unwrap_or(0.0),
            hop.worst_ms.unwrap_or(0.0),
            hop.stdev_ms().unwrap_or(0.0),
            hop.jitter_last_ms.unwrap_or(0.0),
            hop.jitter_avg_ms().unwrap_or(0.0),
            hop.jitter_max_ms.unwrap_or(0.0),
            json_escape(&spark),
            if idx + 1 < visible { "," } else { "" }
        ));
    }

    out.push_str("  ]\n}\n");
    out
}

pub fn build_html_report(state: &MtrState, dns: &DnsCache, asn: &AsnCache) -> String {
    let visible = state.visible_hops();
    let ts = Local::now().format("%Y-%m-%d %H:%M:%S %Z").to_string();
    let mut rows = String::new();

    for hop in &state.hops[..visible] {
        let (asn_s, host) = match hop.addr {
            Some(ip) => (
                asn.lookup(ip),
                dns.display_host_formatted(ip, state.resolve_dns, state.show_ips),
            ),
            None => ("???".into(), "(no reply)".into()),
        };
        let loss = hop.loss_pct();
        let loss_cls = if loss >= 50.0 {
            "bad"
        } else if loss > 0.0 {
            "warn"
        } else {
            "good"
        };
        let avg = hop.avg_ms().unwrap_or(0.0);
        let lat_cls = if avg >= 100.0 {
            "bad"
        } else if avg >= 30.0 {
            "warn"
        } else {
            "good"
        };

        // Colored HTML sparkline spans
        let mut spark_html = String::new();
        let samples = hop.recent_samples(20);
        let max_v = samples.iter().filter_map(|&x| x).fold(10.0_f64, f64::max);
        let min_v = samples.iter().filter_map(|&x| x).fold(max_v, f64::min);
        let span = (max_v - min_v).max(1.0);
        const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
        for s in samples {
            match s {
                None => spark_html.push_str("<span class=\"bad\">×</span>"),
                Some(v) => {
                    let idx = (((v - min_v) / span).clamp(0.0, 1.0) * 7.0).round() as usize;
                    let cls = if v >= 100.0 {
                        "bad"
                    } else if v >= 30.0 {
                        "warn"
                    } else {
                        "good"
                    };
                    spark_html.push_str(&format!("<span class=\"{}\">{}</span>", cls, BLOCKS[idx.min(7)]));
                }
            }
        }

        rows.push_str(&format!(
            "<tr>\
<td>{}</td>\
<td class=\"asn\">{}</td>\
<td class=\"host\">{}</td>\
<td class=\"num {}\">{:.1}%</td>\
<td class=\"num\">{}</td>\
<td class=\"num\">{}</td>\
<td class=\"num\">{:.1}</td>\
<td class=\"num {}\">{:.1}</td>\
<td class=\"num\">{:.1}</td>\
<td class=\"num\">{:.1}</td>\
<td class=\"num\">{:.1}</td>\
<td class=\"num\">{:.1}</td>\
<td class=\"num\">{:.1}</td>\
<td class=\"num\">{:.1}</td>\
<td class=\"num\">{:.1}</td>\
<td class=\"spark\">{}</td>\
</tr>\n",
            hop.ttl,
            html_escape(&asn_s),
            html_escape(&host),
            loss_cls,
            loss,
            hop.sent,
            hop.received,
            hop.last_ms.unwrap_or(0.0),
            lat_cls,
            avg,
            hop.ema_ms.unwrap_or(0.0),
            hop.best_ms.unwrap_or(0.0),
            hop.worst_ms.unwrap_or(0.0),
            hop.stdev_ms().unwrap_or(0.0),
            hop.jitter_last_ms.unwrap_or(0.0),
            hop.jitter_avg_ms().unwrap_or(0.0),
            hop.jitter_max_ms.unwrap_or(0.0),
            spark_html
        ));
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<title>mtr-rs Report — {target} ({target_ip})</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background:#14171c; color:#e6eaf2; margin:24px; }}
  .card {{ background:#1e222b; border:1px solid #303645; border-radius:12px; padding:18px 22px; max-width:1280px; margin:auto; }}
  h1 {{ font-size:20px; margin:0 0 6px 0; color:#8be9fd; }}
  .meta {{ font-size:13px; color:#98a2b3; margin-bottom:16px; }}
  table {{ width:100%; border-collapse:collapse; font-family:ui-monospace,monospace; font-size:13px; }}
  th {{ text-align:left; padding:8px 6px; border-bottom:1px solid #3a4152; color:#98a2b3; font-size:11px; text-transform:uppercase; }}
  td {{ padding:7px 6px; border-bottom:1px solid #272c38; }}
  tr:hover {{ background:#262b36; }}
  .num {{ text-align:right; }}
  .asn {{ color:#8be9fd; }}
  .good {{ color:#50fa7b; }}
  .warn {{ color:#f1fa8c; }}
  .bad {{ color:#ff5555; font-weight:600; }}
  .spark {{ letter-spacing:1px; font-size:14px; white-space:nowrap; }}
</style>
</head>
<body>
<div class="card">
  <h1>mtr-rs Network Report — {target} ({target_ip})</h1>
  <div class="meta">Source: {src_host} ({src_ip}) &bull; Backend: {backend} &bull; Cycles: {cycles} &bull; Generated: {ts}</div>
  <table>
    <thead>
      <tr>
        <th>#</th><th>ASN</th><th>Host / IP</th>
        <th class="num">Loss%</th><th class="num">Snt</th><th class="num">Rcv</th>
        <th class="num">Last</th><th class="num">Avg</th><th class="num">EMA</th>
        <th class="num">Best</th><th class="num">Wrst</th><th class="num">StDev</th>
        <th class="num">Jint</th><th class="num">Javg</th><th class="num">Jmax</th>
        <th>Sparkline</th>
      </tr>
    </thead>
    <tbody>
      {rows}
    </tbody>
  </table>
</div>
</body>
</html>
"#,
        target = html_escape(&state.target_host),
        target_ip = state.target_ip,
        src_host = html_escape(&state.local_host),
        src_ip = html_escape(&state.local_ip),
        backend = html_escape(&state.backend_name),
        cycles = state.cycles,
        ts = html_escape(&ts),
        rows = rows
    )
}

// ============================================================================
// Session Record & Replay (--mtr-record / --mtr-replay)
// ============================================================================

pub struct MtrRecorder {
    file: File,
}

impl MtrRecorder {
    pub fn create(path: &Path, state: &MtrState) -> Result<Self, String> {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .map_err(|e| format!("Gagal membuat file rekaman '{}': {}", path.display(), e))?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let hdr = format!(
            "{{\"type\":\"meta\",\"version\":\"{}\",\"ts_ms\":{},\"local_host\":\"{}\",\"local_ip\":\"{}\",\"target_host\":\"{}\",\"target_ip\":\"{}\",\"backend\":\"{}\",\"max_ttl\":{}}}\n",
            VERSION,
            now_ms,
            json_escape(&state.local_host),
            json_escape(&state.local_ip),
            json_escape(&state.target_host),
            state.target_ip,
            json_escape(&state.backend_name),
            state.hops.len()
        );
        file.write_all(hdr.as_bytes())
            .map_err(|e| format!("Gagal menulis header rekaman: {}", e))?;
        Ok(Self { file })
    }

    pub fn record_cycle(&mut self, state: &MtrState) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let visible = state.visible_hops();
        for hop in &state.hops[..visible] {
            if hop.sent == 0 {
                continue;
            }
            let last_sample = hop.history.back().copied().flatten();
            let ip_s = hop.addr.map(|a| a.to_string()).unwrap_or_default();
            let line = match last_sample {
                Some(rtt) => format!(
                    "{{\"type\":\"sample\",\"ts_ms\":{},\"cycle\":{},\"ttl\":{},\"ip\":\"{}\",\"rtt_ms\":{:.3},\"reached\":{}}}\n",
                    now_ms, state.cycles, hop.ttl, ip_s, rtt, hop.reached_target
                ),
                None => format!(
                    "{{\"type\":\"sample\",\"ts_ms\":{},\"cycle\":{},\"ttl\":{},\"ip\":\"{}\",\"rtt_ms\":null,\"reached\":false}}\n",
                    now_ms, state.cycles, hop.ttl, ip_s
                ),
            };
            let _ = self.file.write_all(line.as_bytes());
        }
        let _ = self.file.flush();
    }
}

fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\":\"", key);
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_json_num(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\":", key);
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    let end = rest
        .find(|c: char| c == ',' || c == '}' || c.is_whitespace())
        .unwrap_or(rest.len());
    let val = rest[..end].trim();
    if val == "null" || val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

pub fn load_replay_state(
    path: &Path,
    resolve_dns: bool,
    show_ips: bool,
    show_asn: bool,
) -> Result<MtrState, String> {
    let file = File::open(path)
        .map_err(|e| format!("Gagal membuka file rekaman '{}': {}", path.display(), e))?;
    let reader = BufReader::new(file);

    let mut state: Option<MtrState> = None;
    let mut max_cycle: u64 = 0;

    for line_res in reader.lines() {
        let line = line_res.map_err(|e| format!("Gagal membaca baris rekaman: {}", e))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("\"type\":\"meta\"") {
            let local_host = extract_json_str(trimmed, "local_host").unwrap_or_else(|| "recorded".into());
            let local_ip = extract_json_str(trimmed, "local_ip").unwrap_or_else(|| "0.0.0.0".into());
            let target_host = extract_json_str(trimmed, "target_host").unwrap_or_else(|| "unknown".into());
            let target_ip: IpAddr = extract_json_str(trimmed, "target_ip")
                .and_then(|s| s.parse().ok())
                .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)));
            let backend = format!(
                "replay({})",
                extract_json_str(trimmed, "backend").unwrap_or_else(|| "recorded".into())
            );
            let max_ttl: u8 = extract_json_num(trimmed, "max_ttl")
                .and_then(|s| s.parse().ok())
                .unwrap_or(30)
                .clamp(1, 64);
            state = Some(MtrState::new(
                local_host,
                local_ip,
                target_host,
                target_ip,
                backend,
                max_ttl,
                resolve_dns,
                show_ips,
                show_asn,
            ));
        } else if trimmed.contains("\"type\":\"sample\"") {
            let Some(ref mut st) = state else { continue };
            let cycle: u64 = extract_json_num(trimmed, "cycle")
                .and_then(|s| s.parse().ok())
                .unwrap_or(1);
            max_cycle = max_cycle.max(cycle);
            let ttl: u8 = extract_json_num(trimmed, "ttl")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if ttl == 0 || (ttl as usize) > st.hops.len() {
                continue;
            }
            let rtt_opt: Option<f64> = extract_json_num(trimmed, "rtt_ms")
                .and_then(|s| s.parse().ok());
            let ip_opt: Option<IpAddr> = extract_json_str(trimmed, "ip")
                .filter(|s| !s.is_empty())
                .and_then(|s| s.parse().ok());
            let reached = trimmed.contains("\"reached\":true");

            let hop = &mut st.hops[(ttl - 1) as usize];
            match (ip_opt, rtt_opt) {
                (Some(ip), Some(rtt)) => {
                    hop.record_reply(ip, rtt, reached);
                    if reached {
                        st.target_ttl = Some(st.target_ttl.map_or(ttl, |cur| cur.min(ttl)));
                    }
                }
                _ => hop.record_timeout(),
            }
        }
    }

    let mut st = state.ok_or_else(|| "File rekaman tidak memiliki header metadata valid".to_string())?;
    st.cycles = max_cycle;
    Ok(st)
}

/// Spawn a lightweight background watcher that records every completed cycle into `path`.
pub fn spawn_recorder_thread(
    state: Arc<Mutex<MtrState>>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    path: std::path::PathBuf,
) -> Result<std::thread::JoinHandle<()>, String> {
    let mut rec = {
        let st = state.lock().map_err(|_| "State lock poisoned")?;
        MtrRecorder::create(&path, &st)?
    };
    let mut last_cycle = 0u64;
    Ok(std::thread::spawn(move || {
        while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_millis(200));
            if let Ok(st) = state.lock() {
                if st.cycles > last_cycle {
                    last_cycle = st.cycles;
                    rec.record_cycle(&st);
                }
            }
        }
        // Final flush if last cycle landed right before stop
        if let Ok(st) = state.lock() {
            if st.cycles > last_cycle {
                rec.record_cycle(&st);
            }
        }
    }))
}

// ============================================================================
// Wi-Fi & Local Link Detection (Linux & Windows, zero extra crates)
// ============================================================================

#[derive(Debug, Clone)]
pub struct WifiInfo {
    pub ssid: String,
    pub signal_pct: Option<u8>,
    pub channel: Option<String>,
    pub rate: Option<String>,
}

impl WifiInfo {
    pub fn summary(&self) -> String {
        let mut parts = vec![self.ssid.clone()];
        if let Some(sig) = self.signal_pct {
            parts.push(format!("{}%", sig));
        }
        if let Some(ref ch) = self.channel {
            if !ch.is_empty() {
                parts.push(format!("Ch {}", ch));
            }
        }
        if let Some(ref rate) = self.rate {
            if !rate.is_empty() {
                parts.push(rate.clone());
            }
        }
        parts.join(" • ")
    }
}

pub fn detect_wifi_info() -> Option<WifiInfo> {
    #[cfg(target_os = "linux")]
    {
        // Try nmcli first (gives SSID, signal %, channel, bitrate cleanly)
        if let Ok(out) = std::process::Command::new("nmcli")
            .args(["-t", "-f", "ACTIVE,SSID,SIGNAL,CHAN,RATE", "dev", "wifi"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if let Some(rest) = line.strip_prefix("yes:") {
                        let cols: Vec<&str> = rest.split(':').collect();
                        if !cols.is_empty() && !cols[0].trim().is_empty() {
                            return Some(WifiInfo {
                                ssid: cols[0].trim().to_string(),
                                signal_pct: cols.get(1).and_then(|s| s.trim().parse().ok()),
                                channel: cols.get(2).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                                rate: cols.get(3).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                            });
                        }
                    }
                }
            }
        }
        // Fallback: iwgetid + /proc/net/wireless
        if let Ok(out) = std::process::Command::new("iwgetid").arg("-r").output() {
            if out.status.success() {
                let ssid = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !ssid.is_empty() {
                    let mut sig_pct = None;
                    if let Ok(w) = std::fs::read_to_string("/proc/net/wireless") {
                        for line in w.lines().skip(2) {
                            let toks: Vec<&str> = line.split_whitespace().collect();
                            if let Some(q) = toks.get(2) {
                                if let Ok(v) = q.trim_end_matches('.').parse::<f64>() {
                                    sig_pct = Some(((v / 70.0) * 100.0).clamp(0.0, 100.0) as u8);
                                    break;
                                }
                            }
                        }
                    }
                    return Some(WifiInfo {
                        ssid,
                        signal_pct: sig_pct,
                        channel: None,
                        rate: None,
                    });
                }
            }
        }
        None
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let out = std::process::Command::new("netsh")
            .args(["wlan", "show", "interfaces"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut ssid = String::new();
        let mut signal = None;
        let mut channel = None;
        let mut rate = None;
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if key == "ssid" && ssid.is_empty() {
                    ssid = val.to_string();
                } else if key == "signal" {
                    signal = val.trim_end_matches('%').trim().parse::<u8>().ok();
                } else if key == "channel" {
                    channel = Some(val.to_string());
                } else if key.contains("receive rate") {
                    rate = Some(format!("{} Mbps", val));
                }
            }
        }
        if ssid.is_empty() {
            None
        } else {
            Some(WifiInfo {
                ssid,
                signal_pct: signal,
                channel,
                rate,
            })
        }
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        None
    }
}

// ============================================================================
// Doctor Mode (--doctor) — Non-invasive Environment Self-Check
// ============================================================================

pub fn run_doctor_report(target_opt: Option<&str>) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== mtr-rs Doctor v{} (Non-Invasive Self-Check) ===\n",
        VERSION
    ));
    out.push_str(&format!(
        "OS / Arch     : {} / {}\n",
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    out.push_str(&format!("Local Host    : {}\n", get_local_hostname()));
    if let Some(wifi) = detect_wifi_info() {
        out.push_str(&format!("Wi-Fi Link    : {}\n", wifi.summary()));
    }

    // 1. Privileges & OS-specific socket permissions
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        out.push_str(&format!(
            "Effective UID : {} ({})\n",
            uid,
            if uid == 0 { "root" } else { "non-root user" }
        ));
        if let Ok(pgr) = std::fs::read_to_string("/proc/sys/net/ipv4/ping_group_range") {
            let trimmed = pgr.trim().replace('\t', " .. ");
            out.push_str(&format!("ping_group_rng: {} (dgram-icmp unprivileged)\n", trimmed));
        }
        let has_ping = std::process::Command::new("which")
            .arg("ping")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        out.push_str(&format!(
            "Fallback ping : {}\n",
            if has_ping { "OK (tersedia di PATH)" } else { "TIDAK DITEMUKAN" }
        ));
    }
    #[cfg(windows)]
    {
        out.push_str("Windows API   : iphlpapi.dll (IcmpSendEcho / Icmp6SendEcho2, tanpa Administrator)\n");
    }

    // 2. System DNS resolvers
    let dns_servers = detect_system_dns();
    let dns_list: Vec<String> = dns_servers.iter().map(|ip| ip.to_string()).collect();
    out.push_str(&format!("System DNS    : {}\n", dns_list.join(", ")));

    // 3. Target DNS resolution & source IP route prediction (0 packets sent!)
    let target = target_opt.unwrap_or("1.1.1.1");
    out.push_str(&format!("\n--- Target Check: {} ---\n", target));
    let t0 = Instant::now();
    let resolved: Result<Vec<IpAddr>, String> = if let Ok(ip) = target.parse::<IpAddr>() {
        Ok(vec![ip])
    } else {
        (target, 0)
            .to_socket_addrs()
            .map(|it| it.map(|sa| sa.ip()).collect())
            .map_err(|e| e.to_string())
    };

    match resolved {
        Ok(addrs) if !addrs.is_empty() => {
            let dns_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let v4: Vec<String> = addrs.iter().filter(|a| a.is_ipv4()).map(|a| a.to_string()).collect();
            let v6: Vec<String> = addrs.iter().filter(|a| a.is_ipv6()).map(|a| a.to_string()).collect();
            out.push_str(&format!("DNS Resolve   : OK ({:.1} ms)\n", dns_ms));
            if !v4.is_empty() {
                out.push_str(&format!("  IPv4 (A)    : {}\n", v4.join(", ")));
            }
            if !v6.is_empty() {
                out.push_str(&format!("  IPv6 (AAAA) : {}\n", v6.join(", ")));
            }
            let primary = addrs[0];
            let src_ip = detect_local_ip(primary);
            out.push_str(&format!("Source IP     : {} (route prediction ke {}, 0 paket terkirim)\n", src_ip, primary));

            // 4. Backend detection
            match detect_backend(primary, BackendKind::Auto) {
                Ok(b) => {
                    out.push_str(&format!("Active Backend: {} (OK)\n", b.name()));
                    #[cfg(unix)]
                    if b.name() == "ping" {
                        out.push_str("  Tips        : Untuk performa lebih cepat tanpa root, aktifkan:\n");
                        out.push_str("                sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"\n");
                    }
                }
                Err(e) => {
                    out.push_str(&format!("Active Backend: ERROR — {}\n", e));
                }
            }
        }
        Ok(_) => {
            out.push_str("DNS Resolve   : GAGAL (tidak ada alamat IP ditemukan)\n");
        }
        Err(e) => {
            out.push_str(&format!("DNS Resolve   : GAGAL — {}\n", e));
            out.push_str("  Tips        : Periksa koneksi jaringan atau server DNS di /etc/resolv.conf.\n");
        }
    }

    out.push_str("\nStatus        : Doctor self-check selesai (tidak ada paket ICMP yang dikirim).\n");
    out
}
