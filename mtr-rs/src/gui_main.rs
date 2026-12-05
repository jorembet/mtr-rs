#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[allow(dead_code)]
mod asn;
#[allow(dead_code)]
mod dig;
mod icon;
#[allow(dead_code)]
mod net_tools;
#[allow(dead_code)]
mod nmap;
#[allow(dead_code)]
mod probe;
#[allow(dead_code)]
mod report_doctor;
#[allow(dead_code)]
mod stats;

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use chrono::Local;
use eframe::egui::{self, Color32, FontId, RichText, Stroke, Vec2};

use crate::asn::AsnCache;
use crate::probe::{
    detect_backend, parse_target_host_port, run_probe_loop, BackendKind, ProbeConfig,
};
use crate::stats::{detect_local_ip, get_local_hostname, DnsCache, MtrState};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppTab {
    Mtr,
    Dig,
    Nmap,
    Tools,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolSubTab {
    Ssl,
    Routes,
    Whois,
    IpCalc,
}

enum SslPhase {
    Idle,
    Loading(String),
    Done(net_tools::TlsAnalysis),
    Error(String),
}

enum WhoisPhase {
    Idle,
    Loading(String),
    Done(net_tools::WhoisResult),
    Error(String),
}

struct ToolsTabState {
    sub: ToolSubTab,
    // SSL/TLS
    ssl_host: String,
    ssl_port: u16,
    ssl_phase: Arc<Mutex<SslPhase>>,
    // Routing table
    routes: net_tools::RoutingTable,
    route_iface_filter: String,
    // WHOIS
    whois_query: String,
    whois_server: String,
    whois_phase: Arc<Mutex<WhoisPhase>>,
    // IP Calculator
    ipcalc_input: String,
    ipcalc_split: Option<u32>,
}

impl ToolsTabState {
    fn new() -> Self {
        Self {
            sub: ToolSubTab::Ssl,
            ssl_host: "cloudflare.com".to_string(),
            ssl_port: 443,
            ssl_phase: Arc::new(Mutex::new(SslPhase::Idle)),
            routes: net_tools::get_routing_table(),
            route_iface_filter: "ALL".to_string(),
            whois_query: "1.1.1.1".to_string(),
            whois_server: String::new(),
            whois_phase: Arc::new(Mutex::new(WhoisPhase::Idle)),
            ipcalc_input: "192.168.1.10/24".to_string(),
            ipcalc_split: Some(29),
        }
    }

    fn is_busy(&self) -> bool {
        let s = self
            .ssl_phase
            .lock()
            .map(|p| matches!(*p, SslPhase::Loading(_)))
            .unwrap_or(false);
        let w = self
            .whois_phase
            .lock()
            .map(|p| matches!(*p, WhoisPhase::Loading(_)))
            .unwrap_or(false);
        s || w
    }

    fn start_ssl(&mut self) {
        let host = self.ssl_host.trim().to_string();
        if host.is_empty() {
            return;
        }
        let port = self.ssl_port;
        if let Ok(mut p) = self.ssl_phase.lock() {
            *p = SslPhase::Loading(format!("{}:{}", host, port));
        }
        let ph = Arc::clone(&self.ssl_phase);
        thread::spawn(move || match net_tools::analyze_tls(&host, port) {
            Ok(res) => {
                if let Ok(mut p) = ph.lock() {
                    *p = SslPhase::Done(res);
                }
            }
            Err(e) => {
                if let Ok(mut p) = ph.lock() {
                    *p = SslPhase::Error(e);
                }
            }
        });
    }

    fn start_whois(&mut self) {
        let q = self.whois_query.trim().to_string();
        if q.is_empty() {
            return;
        }
        let srv = self.whois_server.trim().to_string();
        if let Ok(mut p) = self.whois_phase.lock() {
            *p = WhoisPhase::Loading(q.clone());
        }
        let ph = Arc::clone(&self.whois_phase);
        thread::spawn(move || {
            let srv_opt = if srv.is_empty() { None } else { Some(srv.as_str()) };
            match net_tools::query_whois(&q, srv_opt) {
                Ok(res) => {
                    if let Ok(mut p) = ph.lock() {
                        *p = WhoisPhase::Done(res);
                    }
                }
                Err(e) => {
                    if let Ok(mut p) = ph.lock() {
                        *p = WhoisPhase::Error(e);
                    }
                }
            }
        });
    }

    fn refresh_routes(&mut self) {
        self.routes = net_tools::get_routing_table();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpVersion {
    Auto,
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ViewMode {
    Table,
    Bars,
    History,
}

enum SessionPhase {
    Idle,
    Resolving(String),
    Running(Arc<Mutex<MtrState>>),
    Stopped(Arc<Mutex<MtrState>>),
    Error(String),
}

enum DigPhase {
    Idle,
    Querying(String),
    Done(dig::DigExecution),
    Error(String),
}

struct DigTabState {
    domain_input: String,
    record_type: String,
    server_input: String,
    subnet_input: String,
    port: u16,
    reverse_mode: bool,
    use_tcp: bool,
    trace_mode: bool,
    nssearch_mode: bool,
    dnssec: bool,
    nsid: bool,
    short_mode: bool,
    identify: bool,
    multiline: bool,
    yaml_mode: bool,
    expandaaaa: bool,
    unknownformat: bool,
    qr_mode: bool,
    usec_mode: bool,
    ttl_units: bool,
    recurse: bool,
    timeout_secs: f64,
    view_raw: bool,
    recent_domains: Vec<String>,
    phase: Arc<Mutex<DigPhase>>,
}

impl DigTabState {
    fn new() -> Self {
        Self {
            domain_input: "google.com".to_string(),
            record_type: "A".to_string(),
            server_input: String::new(),
            subnet_input: String::new(),
            port: 53,
            reverse_mode: false,
            use_tcp: false,
            trace_mode: false,
            nssearch_mode: false,
            dnssec: false,
            nsid: false,
            short_mode: false,
            identify: false,
            multiline: false,
            yaml_mode: false,
            expandaaaa: false,
            unknownformat: false,
            qr_mode: false,
            usec_mode: false,
            ttl_units: false,
            recurse: true,
            timeout_secs: 5.0,
            view_raw: false,
            recent_domains: vec![
                "google.com".into(),
                "cloudflare.com".into(),
                "github.com".into(),
                "1.1.1.1".into(),
                "8.8.8.8".into(),
            ],
            phase: Arc::new(Mutex::new(DigPhase::Idle)),
        }
    }

    fn is_querying(&self) -> bool {
        self.phase
            .lock()
            .map(|p| matches!(*p, DigPhase::Querying(_)))
            .unwrap_or(false)
    }

    fn start_query(&mut self) {
        let target = self.domain_input.trim().to_string();
        if target.is_empty() {
            return;
        }
        if !self.recent_domains.contains(&target) {
            self.recent_domains.insert(0, target.clone());
            self.recent_domains.truncate(15);
        }

        let mut opts = dig::DigOptions::default();
        if self.reverse_mode {
            opts.reverse_ip = Some(target.clone());
        } else {
            opts.qname = target.clone();
            opts.qtype = dig::DnsType::from_str_opt(&self.record_type).unwrap_or(dig::DnsType::A);
        }
        if !self.server_input.trim().is_empty() {
            opts.server = Some(self.server_input.trim().to_string());
        }
        if !self.subnet_input.trim().is_empty() {
            opts.subnet = Some(self.subnet_input.trim().to_string());
        }
        opts.port = self.port;
        opts.use_tcp = self.use_tcp;
        opts.trace = self.trace_mode;
        opts.nssearch = self.nssearch_mode;
        opts.dnssec = self.dnssec;
        opts.nsid = self.nsid;
        opts.short = self.short_mode;
        opts.identify = self.identify;
        opts.multiline = self.multiline;
        opts.yaml = self.yaml_mode;
        opts.expandaaaa = self.expandaaaa;
        opts.unknownformat = self.unknownformat;
        opts.qr = self.qr_mode;
        opts.usec = self.usec_mode;
        opts.ttlunits = self.ttl_units;
        opts.recurse = self.recurse;
        opts.timeout_secs = self.timeout_secs;

        if let Ok(mut p) = self.phase.lock() {
            *p = DigPhase::Querying(target);
        }

        let phase_clone = Arc::clone(&self.phase);
        thread::spawn(move || match dig::execute_dig(opts) {
            Ok(exec) => {
                if let Ok(mut p) = phase_clone.lock() {
                    *p = DigPhase::Done(exec);
                }
            }
            Err(e) => {
                if let Ok(mut p) = phase_clone.lock() {
                    *p = DigPhase::Error(e);
                }
            }
        });
    }

    fn current_formatted(&self) -> Option<String> {
        self.phase.lock().ok().and_then(|p| match &*p {
            DigPhase::Done(exec) => Some(exec.formatted.clone()),
            _ => None,
        })
    }
}

enum NmapPhase {
    Idle,
    Scanning(String),
    Done(nmap::NmapReport),
    Error(String),
}

struct NmapTabState {
    target_input: String,
    port_spec: String,
    ping_scan: bool,
    skip_discovery: bool,
    scan_udp: bool,
    service_version: bool,
    script_scan: bool,
    os_detect: bool,
    show_reason: bool,
    sequential: bool,
    open_only: bool,
    timing: u8,
    view_raw: bool,
    recent_targets: Vec<String>,
    progress_done: Arc<AtomicUsize>,
    progress_total: Arc<AtomicUsize>,
    cancel_flag: Arc<AtomicBool>,
    phase: Arc<Mutex<NmapPhase>>,
}

impl NmapTabState {
    fn new() -> Self {
        Self {
            target_input: "1.1.1.1".to_string(),
            port_spec: "top100".to_string(),
            ping_scan: false,
            skip_discovery: false,
            scan_udp: false,
            service_version: true,
            script_scan: false,
            os_detect: false,
            show_reason: true,
            sequential: false,
            open_only: false,
            timing: 4,
            view_raw: false,
            recent_targets: vec![
                "1.1.1.1".into(),
                "192.168.1.1".into(),
                "127.0.0.1".into(),
                "google.com".into(),
            ],
            progress_done: Arc::new(AtomicUsize::new(0)),
            progress_total: Arc::new(AtomicUsize::new(0)),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            phase: Arc::new(Mutex::new(NmapPhase::Idle)),
        }
    }

    fn is_scanning(&self) -> bool {
        self.phase
            .lock()
            .map(|p| matches!(*p, NmapPhase::Scanning(_)))
            .unwrap_or(false)
    }

    fn stop_scan(&self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
    }

    fn start_scan(&mut self) {
        let target = self.target_input.trim().to_string();
        if target.is_empty() {
            return;
        }
        if !self.recent_targets.contains(&target) {
            self.recent_targets.insert(0, target.clone());
            self.recent_targets.truncate(15);
        }

        let ports = match self.port_spec.trim().to_ascii_lowercase().as_str() {
            "" | "top100" => nmap::TOP_PORTS.iter().map(|&(p, _)| p).collect(),
            "top30" | "fast" | "-f" => nmap::TOP_PORTS.iter().take(30).map(|&(p, _)| p).collect(),
            other => match nmap::parse_port_spec(other) {
                Ok(v) => v,
                Err(e) => {
                    if let Ok(mut p) = self.phase.lock() {
                        *p = NmapPhase::Error(e);
                    }
                    return;
                }
            },
        };

        let mut opts = nmap::NmapOptions::default();
        opts.targets = target.split_whitespace().map(|s| s.to_string()).collect();
        opts.ports = ports;
        opts.ping_scan = self.ping_scan;
        opts.skip_discovery = self.skip_discovery;
        opts.scan_udp = self.scan_udp;
        opts.service_version = self.service_version;
        opts.script_scan = self.script_scan;
        opts.os_detect = self.os_detect;
        opts.show_reason = self.show_reason;
        opts.sequential = self.sequential;
        opts.open_only = self.open_only;
        opts.timing = self.timing;
        match self.timing {
            2 => { opts.timeout_ms = 1200; opts.concurrency = 32; }
            3 => { opts.timeout_ms = 800; opts.concurrency = 128; }
            4 => { opts.timeout_ms = 450; opts.concurrency = 200; }
            _ => { opts.timeout_ms = 250; opts.concurrency = 256; }
        }

        self.cancel_flag.store(false, Ordering::Relaxed);
        self.progress_done.store(0, Ordering::Relaxed);
        self.progress_total.store(0, Ordering::Relaxed);
        if let Ok(mut p) = self.phase.lock() {
            *p = NmapPhase::Scanning(target);
        }

        let pd = Arc::clone(&self.progress_done);
        let pt = Arc::clone(&self.progress_total);
        let cancel = Arc::clone(&self.cancel_flag);
        let phase_clone = Arc::clone(&self.phase);

        thread::spawn(move || match nmap::run_nmap_scan(&opts, Some(pd), Some(pt), Some(cancel)) {
            Ok(rep) => {
                if let Ok(mut p) = phase_clone.lock() {
                    *p = NmapPhase::Done(rep);
                }
            }
            Err(e) => {
                if let Ok(mut p) = phase_clone.lock() {
                    *p = NmapPhase::Error(e);
                }
            }
        });
    }

    fn current_formatted(&self) -> Option<String> {
        self.phase.lock().ok().and_then(|p| match &*p {
            NmapPhase::Done(r) => Some(r.formatted.clone()),
            _ => None,
        })
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_os_theme() -> (bool, Color32) {
    use std::process::Command;

    let read_gsetting = |key: &str| -> String {
        Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", key])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .trim_matches('\'')
                    .to_ascii_lowercase()
            })
            .unwrap_or_default()
    };

    let color_scheme = read_gsetting("color-scheme");
    let gtk_theme = read_gsetting("gtk-theme");
    let dark = if color_scheme.contains("light") {
        false
    } else if color_scheme.contains("dark") || gtk_theme.contains("dark") {
        true
    } else {
        true
    };

    let accent_name = read_gsetting("accent-color");
    let accent = match accent_name.as_str() {
        "blue" => Color32::from_rgb(0x35, 0x84, 0xE4),
        "orange" => Color32::from_rgb(0xE9, 0x54, 0x20),
        "bark" => Color32::from_rgb(0x78, 0x78, 0x59),
        "sage" => Color32::from_rgb(0x65, 0x7B, 0x69),
        "olive" => Color32::from_rgb(0x4B, 0x85, 0x01),
        "viridian" => Color32::from_rgb(0x03, 0x87, 0x5B),
        "prussian" | "teal" => Color32::from_rgb(0x30, 0x82, 0x80),
        "purple" => Color32::from_rgb(0x77, 0x64, 0xD8),
        "magenta" | "pink" => Color32::from_rgb(0xB3, 0x4C, 0xB3),
        "red" => Color32::from_rgb(0xDA, 0x34, 0x50),
        _ => Color32::from_rgb(0x35, 0x84, 0xE4),
    };

    (dark, accent)
}

#[cfg(not(target_os = "linux"))]
fn detect_linux_os_theme() -> (bool, Color32) {
    (true, Color32::from_rgb(0x35, 0x84, 0xE4))
}

fn apply_modern_style(ctx: &egui::Context, dark: bool, accent: Color32) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(11.0, 5.5);
    style.spacing.interact_size.y = 26.0;
    style.spacing.indent = 16.0;
    style.spacing.combo_height = 240.0;

    let mut v = if dark {
        let mut d = egui::Visuals::dark();
        d.panel_fill = Color32::from_rgb(0x1B, 0x1E, 0x24);
        d.window_fill = Color32::from_rgb(0x22, 0x26, 0x2E);
        d.extreme_bg_color = Color32::from_rgb(0x14, 0x17, 0x1C);
        d.faint_bg_color = Color32::from_rgb(0x23, 0x27, 0x30);
        d.override_text_color = Some(Color32::from_rgb(0xE6, 0xEA, 0xF2));

        d.widgets.noninteractive.bg_fill = Color32::from_rgb(0x22, 0x26, 0x2E);
        d.widgets.noninteractive.weak_bg_fill = Color32::from_rgb(0x22, 0x26, 0x2E);
        d.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(0x32, 0x38, 0x46));
        d.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(0xB8, 0xC1, 0xD1));

        d.widgets.inactive.bg_fill = Color32::from_rgb(0x2A, 0x2F, 0x3A);
        d.widgets.inactive.weak_bg_fill = Color32::from_rgb(0x2A, 0x2F, 0x3A);
        d.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(0x3A, 0x41, 0x52));
        d.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(0xDC, 0xE2, 0xEC));

        d.widgets.hovered.bg_fill = Color32::from_rgb(0x35, 0x3C, 0x4B);
        d.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x35, 0x3C, 0x4B);
        d.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, accent);
        d.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);

        d.widgets.active.bg_fill = accent;
        d.widgets.active.weak_bg_fill = accent;
        d.widgets.active.bg_stroke = Stroke::new(1.0_f32, accent);
        d.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
        d
    } else {
        let mut l = egui::Visuals::light();
        l.panel_fill = Color32::from_rgb(0xF5, 0xF6, 0xF9);
        l.window_fill = Color32::from_rgb(0xFF, 0xFF, 0xFF);
        l.extreme_bg_color = Color32::from_rgb(0xFF, 0xFF, 0xFF);
        l.faint_bg_color = Color32::from_rgb(0xEE, 0xF1, 0xF6);

        l.widgets.noninteractive.bg_fill = Color32::from_rgb(0xFF, 0xFF, 0xFF);
        l.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(0xDC, 0xE1, 0xEB));

        l.widgets.inactive.bg_fill = Color32::from_rgb(0xEC, 0xEF, 0xF5);
        l.widgets.inactive.weak_bg_fill = Color32::from_rgb(0xEC, 0xEF, 0xF5);
        l.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(0xD4, 0xDA, 0xE6));

        l.widgets.hovered.bg_fill = Color32::from_rgb(0xE2, 0xE7, 0xF1);
        l.widgets.hovered.weak_bg_fill = Color32::from_rgb(0xE2, 0xE7, 0xF1);
        l.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, accent);
        l
    };

    let r_widget = egui::Rounding::same(7.0);
    v.widgets.noninteractive.rounding = egui::Rounding::same(9.0);
    v.widgets.inactive.rounding = r_widget;
    v.widgets.hovered.rounding = r_widget;
    v.widgets.active.rounding = r_widget;
    v.widgets.open.rounding = r_widget;
    v.window_rounding = egui::Rounding::same(10.0);
    v.menu_rounding = egui::Rounding::same(8.0);
    v.selection.bg_fill = accent;
    v.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
    v.hyperlink_color = accent;

    style.visuals = v;
    ctx.set_style(style);
}

fn nav_pill_button(ui: &mut egui::Ui, label: &str, selected: bool, accent: Color32) -> bool {
    let text = if selected {
        RichText::new(label).strong().color(Color32::WHITE)
    } else {
        RichText::new(label).strong()
    };
    let mut btn = egui::Button::new(text).rounding(egui::Rounding::same(8.0));
    if selected {
        btn = btn.fill(accent).stroke(Stroke::new(1.0_f32, accent));
    }
    ui.add(btn).clicked()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccentChoice {
    OsAuto,
    Blue,
    Emerald,
    Purple,
    Amber,
    Rose,
    Cyan,
}

impl AccentChoice {
    fn label(self) -> &'static str {
        match self {
            AccentChoice::OsAuto => "OS Auto",
            AccentChoice::Blue => "Blue",
            AccentChoice::Emerald => "Emerald",
            AccentChoice::Purple => "Purple",
            AccentChoice::Amber => "Amber",
            AccentChoice::Rose => "Rose",
            AccentChoice::Cyan => "Cyan",
        }
    }

    fn color(self, os_accent: Color32) -> Color32 {
        match self {
            AccentChoice::OsAuto => os_accent,
            AccentChoice::Blue => Color32::from_rgb(0x35, 0x84, 0xE4),
            AccentChoice::Emerald => Color32::from_rgb(0x2E, 0xC2, 0x7E),
            AccentChoice::Purple => Color32::from_rgb(0x91, 0x41, 0xAC),
            AccentChoice::Amber => Color32::from_rgb(0xE5, 0xA5, 0x0A),
            AccentChoice::Rose => Color32::from_rgb(0xE0, 0x1B, 0x24),
            AccentChoice::Cyan => Color32::from_rgb(0x06, 0xB6, 0xD4),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SparklineTheme {
    Traffic,
    Ocean,
    Neon,
    Mono,
}

impl SparklineTheme {
    fn label(self) -> &'static str {
        match self {
            SparklineTheme::Traffic => "Traffic (Hijau/Kuning/Merah)",
            SparklineTheme::Ocean => "Ocean (Cyan/Biru/Ungu)",
            SparklineTheme::Neon => "Neon (Hijau/Cyan/Pink)",
            SparklineTheme::Mono => "Monochrome",
        }
    }

    fn bar_color(self, ms: f64, accent: Color32) -> Color32 {
        match self {
            SparklineTheme::Traffic => {
                if ms >= 100.0 {
                    Color32::from_rgb(235, 85, 85)
                } else if ms >= 30.0 {
                    Color32::from_rgb(235, 190, 55)
                } else {
                    Color32::from_rgb(75, 200, 115)
                }
            }
            SparklineTheme::Ocean => {
                if ms >= 100.0 {
                    Color32::from_rgb(168, 85, 247)
                } else if ms >= 30.0 {
                    Color32::from_rgb(59, 130, 246)
                } else {
                    Color32::from_rgb(34, 211, 238)
                }
            }
            SparklineTheme::Neon => {
                if ms >= 100.0 {
                    Color32::from_rgb(244, 63, 94)
                } else if ms >= 30.0 {
                    Color32::from_rgb(56, 189, 248)
                } else {
                    Color32::from_rgb(74, 222, 128)
                }
            }
            SparklineTheme::Mono => accent,
        }
    }
}

struct MtrGuiApp {
    active_tab: AppTab,
    dig: DigTabState,
    nmap: NmapTabState,
    tools: ToolsTabState,
    target_input: String,
    recent_targets: Vec<String>,
    ip_version: IpVersion,
    resolve_dns: bool,
    show_ips: bool,
    show_asn: bool,
    show_geo_isp: bool,
    interval_secs: f64,
    max_ttl: u8,
    timeout_secs: f64,
    packet_size: usize,
    burst_count: u8,
    spike_threshold_ms: f64,
    view_mode: ViewMode,
    dark_mode: bool,
    os_accent: Color32,
    accent_choice: AccentChoice,
    sparkline_theme: SparklineTheme,
    font_scale: f32,
    wifi_info: Arc<Mutex<Option<report_doctor::WifiInfo>>>,

    phase: Arc<Mutex<SessionPhase>>,
    dns: DnsCache,
    asn: AsnCache,
    stop_flag: Arc<AtomicBool>,
    notice: Option<(String, bool)>,
    last_window_title: String,
    doctor_report: Option<String>,
    show_help: bool,
    rec_stop: Option<Arc<AtomicBool>>,
    rec_path: Option<String>,
}

impl MtrGuiApp {
    fn new(initial_target: Option<String>) -> Self {
        let mut recent_targets = vec![
            "1.1.1.1".to_string(),
            "8.8.8.8".to_string(),
            "google.com".to_string(),
            "cloudflare.com".to_string(),
        ];

        let target_input = match initial_target.as_deref() {
            Some(t) if !t.trim().is_empty() => {
                let s = t.trim().to_string();
                if !recent_targets.contains(&s) {
                    recent_targets.insert(0, s.clone());
                }
                s
            }
            _ => "1.1.1.1".to_string(),
        };

        let (os_dark, os_accent) = detect_linux_os_theme();
        let wifi_info = Arc::new(Mutex::new(None));
        {
            let wifi_bg = Arc::clone(&wifi_info);
            thread::spawn(move || {
                let detected = report_doctor::detect_wifi_info();
                if let Ok(mut w) = wifi_bg.lock() {
                    *w = detected;
                }
            });
        }

        let mut app = Self {
            active_tab: AppTab::Mtr,
            dig: DigTabState::new(),
            nmap: NmapTabState::new(),
            tools: ToolsTabState::new(),
            target_input,
            recent_targets,
            ip_version: IpVersion::Auto,
            resolve_dns: true,
            show_ips: true,
            show_asn: true,
            show_geo_isp: true,
            interval_secs: 1.0,
            max_ttl: 30,
            timeout_secs: 1.0,
            packet_size: 64,
            burst_count: 1,
            spike_threshold_ms: 50.0,
            view_mode: ViewMode::Table,
            dark_mode: os_dark,
            os_accent,
            accent_choice: AccentChoice::OsAuto,
            sparkline_theme: SparklineTheme::Traffic,
            font_scale: 1.0,
            wifi_info,
            phase: Arc::new(Mutex::new(SessionPhase::Idle)),
            dns: DnsCache::new(),
            asn: AsnCache::new(),
            stop_flag: Arc::new(AtomicBool::new(false)),
            notice: None,
            last_window_title: String::new(),
            doctor_report: None,
            show_help: false,
            rec_stop: None,
            rec_path: None,
        };

        if initial_target.is_some() {
            app.start_probe();
        }

        app
    }

    fn is_active(&self) -> bool {
        if let Ok(p) = self.phase.lock() {
            matches!(*p, SessionPhase::Resolving(_) | SessionPhase::Running(_))
        } else {
            false
        }
    }

    fn current_state(&self) -> Option<Arc<Mutex<MtrState>>> {
        if let Ok(p) = self.phase.lock() {
            match &*p {
                SessionPhase::Running(st) | SessionPhase::Stopped(st) => Some(Arc::clone(st)),
                _ => None,
            }
        } else {
            None
        }
    }

    fn stop_probe(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Ok(mut p) = self.phase.lock() {
            let next = match &*p {
                SessionPhase::Running(st) => Some(SessionPhase::Stopped(Arc::clone(st))),
                SessionPhase::Resolving(_) => Some(SessionPhase::Idle),
                _ => None,
            };
            if let Some(n) = next {
                *p = n;
            }
        }
    }

    fn start_probe(&mut self) {
        let target = self.target_input.trim().to_string();
        if target.is_empty() {
            self.notice = Some(("Masukkan hostname atau IP target terlebih dahulu.".into(), true));
            return;
        }

        // Stop any existing probe loop
        self.stop_flag.store(true, Ordering::Relaxed);

        if !self.recent_targets.contains(&target) {
            self.recent_targets.insert(0, target.clone());
            if self.recent_targets.len() > 12 {
                self.recent_targets.pop();
            }
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        self.stop_flag = Arc::clone(&stop_flag);
        self.notice = None;

        if let Ok(mut p) = self.phase.lock() {
            *p = SessionPhase::Resolving(target.clone());
        }

        let phase_bg = Arc::clone(&self.phase);
        let ip_version = self.ip_version;
        let max_ttl = self.max_ttl.clamp(1, 64);
        let interval = Duration::from_secs_f64(self.interval_secs.clamp(0.2, 30.0));
        let timeout = Duration::from_secs_f64(self.timeout_secs.clamp(0.2, 10.0));
        let resolve_dns = self.resolve_dns;
        let show_ips = self.show_ips;
        let show_asn = self.show_asn;
        let packet_size = self.packet_size.clamp(28, 9000);
        let burst_count = self.burst_count.clamp(1, 10);

        thread::spawn(move || {
            let (target_host, tcp_port) = parse_target_host_port(&target);
            let target_ip = match resolve_target(&target_host, ip_version) {
                Ok(ip) => ip,
                Err(err) => {
                    if !stop_flag.load(Ordering::Relaxed) {
                        if let Ok(mut p) = phase_bg.lock() {
                            *p = SessionPhase::Error(err);
                        }
                    }
                    return;
                }
            };

            if stop_flag.load(Ordering::Relaxed) {
                return;
            }

            let requested_backend = if tcp_port.is_some() {
                BackendKind::Tcp
            } else {
                BackendKind::Auto
            };
            let backend = match detect_backend(target_ip, requested_backend) {
                Ok(b) => b,
                Err(err) => {
                    if let Ok(mut p) = phase_bg.lock() {
                        *p = SessionPhase::Error(err);
                    }
                    return;
                }
            };

            let local_host = get_local_hostname();
            let local_ip = detect_local_ip(target_ip);
            let initial_backend_label = match tcp_port {
                Some(p) => format!("tcp:{}", p),
                None => backend.name().to_string(),
            };

            let state = Arc::new(Mutex::new(MtrState::new(
                local_host,
                local_ip,
                target,
                target_ip,
                initial_backend_label,
                max_ttl,
                resolve_dns,
                show_ips,
                show_asn,
            )));

            if let Ok(mut p) = phase_bg.lock() {
                *p = SessionPhase::Running(Arc::clone(&state));
            }

            let probe_cfg = ProbeConfig {
                target_ip,
                max_ttl,
                timeout,
                interval,
                max_cycles: None,
                packet_size,
                burst_count,
                backend,
                tcp_port,
            };

            run_probe_loop(probe_cfg, Arc::clone(&state), Arc::clone(&stop_flag));

            if let Ok(mut p) = phase_bg.lock() {
                if matches!(&*p, SessionPhase::Running(cur) if Arc::ptr_eq(cur, &state)) {
                    *p = SessionPhase::Stopped(state);
                }
            }
        });
    }

    fn sync_live_flags(&self) {
        if let Some(st_arc) = self.current_state() {
            if let Ok(mut st) = st_arc.lock() {
                st.resolve_dns = self.resolve_dns;
                st.show_ips = self.show_ips;
                st.show_asn = self.show_asn;
            }
        }
    }

    fn build_text_report(&self) -> Option<String> {
        let st_arc = self.current_state()?;
        let st = st_arc.lock().ok()?;
        let ts = Local::now().format("%Y-%m-%dT%H:%M:%S%z").to_string();
        let mut out = String::new();
        out.push_str(&format!("Start: {}\n", ts));
        out.push_str(&format!(
            "Target: {} ({}) | Backend: {} | Cycles: {}\n",
            st.target_host, st.target_ip, st.backend_name, st.cycles
        ));

        let visible = st.visible_hops();
        if st.show_asn {
            out.push_str(&format!(
                "{:>3}  {:<9} {:<42} {:>6} {:>5} {:>5} {:>6} {:>6} {:>6} {:>6} {:>6}\n",
                "#", "ASN", "Host", "Loss%", "Snt", "Rcv", "Last", "Avg", "Best", "Wrst", "StDev"
            ));
        } else {
            out.push_str(&format!(
                "{:>3}  {:<42} {:>6} {:>5} {:>5} {:>6} {:>6} {:>6} {:>6} {:>6}\n",
                "#", "Host", "Loss%", "Snt", "Rcv", "Last", "Avg", "Best", "Wrst", "StDev"
            ));
        }

        for hop in &st.hops[..visible] {
            let (asn_txt, host_txt) = match hop.addr {
                Some(ip) => (
                    if st.show_asn {
                        self.asn.lookup(ip)
                    } else {
                        String::new()
                    },
                    self.dns.display_host_formatted(ip, st.resolve_dns, st.show_ips),
                ),
                None => ("---".to_string(), "???".to_string()),
            };

            let last = hop.last_ms.unwrap_or(0.0);
            let avg = hop.avg_ms().unwrap_or(0.0);
            let best = hop.best_ms.unwrap_or(0.0);
            let worst = hop.worst_ms.unwrap_or(0.0);
            let stdev = hop.stdev_ms().unwrap_or(0.0);

            if st.show_asn {
                out.push_str(&format!(
                    "{:>3}. {:<9} {:<42} {:>5.1}% {:>5} {:>5} {:>6.1} {:>6.1} {:>6.1} {:>6.1} {:>6.1}\n",
                    hop.ttl, asn_txt, host_txt, hop.loss_pct(), hop.sent, hop.received, last, avg, best, worst, stdev
                ));
            } else {
                out.push_str(&format!(
                    "{:>3}. {:<42} {:>5.1}% {:>5} {:>5} {:>6.1} {:>6.1} {:>6.1} {:>6.1} {:>6.1}\n",
                    hop.ttl, host_txt, hop.loss_pct(), hop.sent, hop.received, last, avg, best, worst, stdev
                ));
            }
        }
        Some(out)
    }

    fn build_csv_report(&self) -> Option<String> {
        let st_arc = self.current_state()?;
        let st = st_arc.lock().ok()?;
        let mut out = String::from("TTL,ASN,Host,IP,LossPct,Sent,Recv,Drop,LastMs,AvgMs,BestMs,WorstMs,StDevMs,JitterMs\n");
        let visible = st.visible_hops();
        for hop in &st.hops[..visible] {
            let (asn_txt, host_txt, ip_txt) = match hop.addr {
                Some(ip) => (
                    if st.show_asn {
                        self.asn.lookup(ip)
                    } else {
                        String::new()
                    },
                    self.dns.display_host(ip, st.resolve_dns),
                    ip.to_string(),
                ),
                None => (String::new(), "???".to_string(), String::new()),
            };
            out.push_str(&format!(
                "{},{},\"{}\",{},{:.1},{},{},{},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1}\n",
                hop.ttl,
                asn_txt,
                host_txt.replace('"', "\"\""),
                ip_txt,
                hop.loss_pct(),
                hop.sent,
                hop.received,
                hop.sent.saturating_sub(hop.received),
                hop.last_ms.unwrap_or(0.0),
                hop.avg_ms().unwrap_or(0.0),
                hop.best_ms.unwrap_or(0.0),
                hop.worst_ms.unwrap_or(0.0),
                hop.stdev_ms().unwrap_or(0.0),
                hop.jitter_last_ms.unwrap_or(0.0),
            ));
        }
        Some(out)
    }
}

impl Drop for MtrGuiApp {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }
}

fn resolve_target(target: &str, version: IpVersion) -> Result<IpAddr, String> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        if version == IpVersion::V4 && !ip.is_ipv4() {
            return Err(format!("Target '{}' adalah IPv6, tetapi mode IPv4 dipilih.", target));
        }
        if version == IpVersion::V6 && !ip.is_ipv6() {
            return Err(format!("Target '{}' adalah IPv4, tetapi mode IPv6 dipilih.", target));
        }
        return Ok(ip);
    }

    let addrs: Vec<IpAddr> = (target, 0)
        .to_socket_addrs()
        .map_err(|e| format!("Gagal resolve '{}': {}", target, e))?
        .map(|sa| sa.ip())
        .collect();

    match version {
        IpVersion::V4 => addrs
            .into_iter()
            .find(|ip| ip.is_ipv4())
            .ok_or_else(|| format!("Tidak ditemukan alamat IPv4 untuk '{}'", target)),
        IpVersion::V6 => addrs
            .into_iter()
            .find(|ip| ip.is_ipv6())
            .ok_or_else(|| format!("Tidak ditemukan alamat IPv6 untuk '{}'", target)),
        IpVersion::Auto => addrs
            .into_iter()
            .next()
            .ok_or_else(|| format!("Tidak ditemukan alamat IP untuk '{}'", target)),
    }
}

impl eframe::App for MtrGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let active_accent = self.accent_choice.color(self.os_accent);
        apply_modern_style(ctx, self.dark_mode, active_accent);

        // Keyboard zoom shortcuts: Ctrl + / Ctrl - / Ctrl 0
        ctx.input(|i| {
            if i.modifiers.ctrl {
                if i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals) {
                    self.font_scale = (self.font_scale + 0.1).clamp(0.75, 1.8);
                } else if i.key_pressed(egui::Key::Minus) {
                    self.font_scale = (self.font_scale - 0.1).clamp(0.75, 1.8);
                } else if i.key_pressed(egui::Key::Num0) {
                    self.font_scale = 1.0;
                }
            }
        });
        ctx.set_zoom_factor(self.font_scale);

        let active = self.is_active();
        if active || self.dig.is_querying() || self.nmap.is_scanning() || self.tools.is_busy() {
            ctx.request_repaint_after(Duration::from_millis(120));
        }

        // Compute active host / query label for Window Title & Header Bar
        let active_host_label: Option<String> = match self.active_tab {
            AppTab::Mtr => self.phase.lock().ok().and_then(|p| match &*p {
                SessionPhase::Resolving(t) => Some(format!("Resolving {}...", t)),
                SessionPhase::Running(st) | SessionPhase::Stopped(st) => st.lock().ok().map(|s| {
                    let ip_s = s.target_ip.to_string();
                    if s.target_host.eq_ignore_ascii_case(&ip_s) {
                        ip_s
                    } else {
                        format!("{} ({})", s.target_host, ip_s)
                    }
                }),
                _ => None,
            }),
            AppTab::Dig => self.dig.phase.lock().ok().and_then(|p| match &*p {
                DigPhase::Querying(t) => Some(format!("dig {}...", t)),
                DigPhase::Done(exec) => Some(format!(
                    "dig {} {}",
                    exec.options.qname, exec.options.qtype
                )),
                _ => None,
            }),
            AppTab::Nmap => self.nmap.phase.lock().ok().and_then(|p| match &*p {
                NmapPhase::Scanning(t) => Some(format!("nmap {}...", t)),
                NmapPhase::Done(rep) => rep
                    .hosts
                    .first()
                    .map(|h| format!("nmap {} ({} hosts)", h.input_target, rep.hosts.len())),
                _ => None,
            }),
            AppTab::Tools => Some(match self.tools.sub {
                ToolSubTab::Ssl => format!("SSL/TLS {}:{}", self.tools.ssl_host, self.tools.ssl_port),
                ToolSubTab::Routes => "Routing Table".into(),
                ToolSubTab::Whois => format!("WHOIS {}", self.tools.whois_query),
                ToolSubTab::IpCalc => format!("IP Calc {}", self.tools.ipcalc_input),
            }),
        };

        let desired_title = match &active_host_label {
            Some(h) => format!("mtr-rs v{} — {}", VERSION, h),
            None => format!("mtr-rs v{} — My Traceroute & DNS Lookup", VERSION),
        };
        if self.last_window_title != desired_title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(desired_title.clone()));
            self.last_window_title = desired_title;
        }

        // Top mode switcher & modern header bar
        let header_bg = if self.dark_mode {
            Color32::from_rgb(0x22, 0x26, 0x2F)
        } else {
            Color32::from_rgb(0xFF, 0xFF, 0xFF)
        };
        let header_border = if self.dark_mode {
            Color32::from_rgb(0x32, 0x38, 0x46)
        } else {
            Color32::from_rgb(0xDC, 0xE1, 0xEB)
        };
        egui::TopBottomPanel::top("mode_tabs_panel")
            .frame(
                egui::Frame::none()
                    .fill(header_bg)
                    .stroke(Stroke::new(1.0_f32, header_border))
                    .inner_margin(egui::Margin::symmetric(14.0, 9.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("mtr-rs")
                            .size(15.0)
                            .strong()
                            .color(active_accent),
                    );
                    ui.label(RichText::new(format!("v{}", VERSION)).small().weak());
                    ui.add_space(6.0);

                    if nav_pill_button(
                        ui,
                        "🌐 MTR Traceroute",
                        self.active_tab == AppTab::Mtr,
                        active_accent,
                    ) {
                        self.active_tab = AppTab::Mtr;
                    }
                    if nav_pill_button(
                        ui,
                        "🔎 DNS Lookup (dig)",
                        self.active_tab == AppTab::Dig,
                        active_accent,
                    ) {
                        self.active_tab = AppTab::Dig;
                    }
                    if nav_pill_button(
                        ui,
                        "🛡 Port Scan (nmap)",
                        self.active_tab == AppTab::Nmap,
                        active_accent,
                    ) {
                        self.active_tab = AppTab::Nmap;
                    }
                    if nav_pill_button(
                        ui,
                        "🧰 Tools",
                        self.active_tab == AppTab::Tools,
                        active_accent,
                    ) {
                        self.active_tab = AppTab::Tools;
                    }

                    if let Some(ref host_lbl) = active_host_label {
                        ui.add_space(8.0);
                        let badge_bg = if self.dark_mode {
                            Color32::from_rgb(0x19, 0x2B, 0x24)
                        } else {
                            Color32::from_rgb(0xE8, 0xF7, 0xEE)
                        };
                        let badge_fg = if self.dark_mode {
                            Color32::from_rgb(0x52, 0xE0, 0x8B)
                        } else {
                            Color32::from_rgb(0x16, 0x7A, 0x3E)
                        };
                        egui::Frame::none()
                            .fill(badge_bg)
                            .rounding(egui::Rounding::same(12.0))
                            .inner_margin(egui::Margin::symmetric(10.0, 3.0))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(format!("● {}", host_lbl))
                                        .small()
                                        .strong()
                                        .monospace()
                                        .color(badge_fg),
                                );
                            });
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let theme_lbl = if self.dark_mode { "☀ Light" } else { "🌙 Dark" };
                        if ui.button(theme_lbl).clicked() {
                            self.dark_mode = !self.dark_mode;
                        }
                        ui.menu_button("🎨 Tema", |ui| {
                            ui.label(RichText::new("Warna Aksen").strong().small());
                            for choice in [
                                AccentChoice::OsAuto,
                                AccentChoice::Blue,
                                AccentChoice::Emerald,
                                AccentChoice::Purple,
                                AccentChoice::Amber,
                                AccentChoice::Rose,
                                AccentChoice::Cyan,
                            ] {
                                ui.selectable_value(&mut self.accent_choice, choice, choice.label());
                            }
                            ui.separator();
                            ui.label(RichText::new("Warna Sparkline").strong().small());
                            for st in [
                                SparklineTheme::Traffic,
                                SparklineTheme::Ocean,
                                SparklineTheme::Neon,
                                SparklineTheme::Mono,
                            ] {
                                ui.selectable_value(&mut self.sparkline_theme, st, st.label());
                            }
                        });
                        ui.add_space(2.0);
                        if ui
                            .button("🩺 Doctor")
                            .on_hover_text("Self-check lingkungan (DNS, route, source IP, backend tanpa kirim paket)")
                            .clicked()
                        {
                            let t = self.target_input.trim().to_string();
                            let opt = if t.is_empty() { None } else { Some(t.as_str()) };
                            self.doctor_report = Some(report_doctor::run_doctor_report(opt));
                        }
                        ui.add_space(2.0);
                        if ui
                            .button("❓ Help")
                            .on_hover_text("Panduan format query & cara penggunaan mtr-rs (GUI & CLI)")
                            .clicked()
                        {
                            self.show_help = !self.show_help;
                        }
                        ui.add_space(2.0);
                        if ui
                            .button("A+")
                            .on_hover_text("Perbesar font (Ctrl +)")
                            .clicked()
                        {
                            self.font_scale = (self.font_scale + 0.1).clamp(0.75, 1.8);
                        }
                        if ui
                            .button(format!("{:.0}%", self.font_scale * 100.0))
                            .on_hover_text("Reset ukuran font ke 100% (Ctrl 0)")
                            .clicked()
                        {
                            self.font_scale = 1.0;
                        }
                        if ui
                            .button("A-")
                            .on_hover_text("Perkecil font (Ctrl -)")
                            .clicked()
                        {
                            self.font_scale = (self.font_scale - 0.1).clamp(0.75, 1.8);
                        }
                    });
                });
            });

        // Top control panel
        egui::TopBottomPanel::top("top_panel")
            .frame(egui::Frame::side_top_panel(&ctx.style()).inner_margin(egui::Margin::same(10.0)))
            .show(ctx, |ui| match self.active_tab {
                AppTab::Mtr => {
                // Row 1: Target input & primary action buttons
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Target:").strong());

                    let te = ui.add_sized(
                        [240.0, 24.0],
                        egui::TextEdit::singleline(&mut self.target_input)
                            .hint_text("Hostname atau IP (contoh: 1.1.1.1)"),
                    );
                    if te.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        self.start_probe();
                    }

                    egui::ComboBox::from_id_salt("recent_targets_combo")
                        .selected_text("Riwayat")
                        .width(95.0)
                        .show_ui(ui, |ui| {
                            let list = self.recent_targets.clone();
                            for item in list {
                                if ui.selectable_label(self.target_input == item, &item).clicked() {
                                    self.target_input = item;
                                }
                            }
                        });

                    ui.add_space(4.0);

                    if active {
                        let stop_btn = egui::Button::new(
                            RichText::new("⏹ Stop").color(Color32::WHITE).strong(),
                        )
                        .fill(Color32::from_rgb(195, 55, 55));
                        if ui.add_sized([76.0, 24.0], stop_btn).clicked() {
                            self.stop_probe();
                        }
                    } else {
                        let start_btn = egui::Button::new(
                            RichText::new("▶ Start").color(Color32::WHITE).strong(),
                        )
                        .fill(Color32::from_rgb(38, 145, 78));
                        if ui.add_sized([76.0, 24.0], start_btn).clicked() {
                            self.start_probe();
                        }
                    }

                    if let Some(st_arc) = self.current_state() {
                        let paused = st_arc.lock().map(|s| s.paused).unwrap_or(false);
                        let pause_lbl = if paused { "▶ Resume" } else { "⏸ Pause" };
                        if ui.add_enabled(active, egui::Button::new(pause_lbl)).clicked() {
                            if let Ok(mut st) = st_arc.lock() {
                                st.paused = !st.paused;
                            }
                        }
                        if ui.button("↻ Reset").clicked() {
                            if let Ok(mut st) = st_arc.lock() {
                                st.reset();
                            }
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let has_data = self.current_state().is_some();
                        if ui
                            .add_enabled(has_data, egui::Button::new("🌐 HTML"))
                            .on_hover_text("Simpan laporan HTML lengkap ke file")
                            .clicked()
                        {
                            if let Some(st_arc) = self.current_state() {
                                if let Ok(st) = st_arc.lock() {
                                    let html = report_doctor::build_html_report(&st, &self.dns, &self.asn);
                                    let safe_host: String = st
                                        .target_host
                                        .chars()
                                        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
                                        .collect();
                                    let ts = Local::now().format("%Y%m%d_%H%M%S");
                                    let fname = format!("mtr-report-{}-{}.html", safe_host, ts);
                                    let dir = std::env::var("HOME")
                                        .or_else(|_| std::env::var("USERPROFILE"))
                                        .map(|h| std::path::PathBuf::from(h).join("Desktop"))
                                        .ok()
                                        .filter(|p| p.exists())
                                        .unwrap_or_else(|| std::path::PathBuf::from("."));
                                    let full = dir.join(fname);
                                    match std::fs::write(&full, html) {
                                        Ok(_) => {
                                            self.notice = Some((
                                                format!("HTML report disimpan: {}", full.display()),
                                                false,
                                            ));
                                        }
                                        Err(e) => {
                                            self.notice = Some((format!("Gagal simpan HTML: {}", e), true));
                                        }
                                    }
                                }
                            }
                        }
                        if ui
                            .add_enabled(has_data, egui::Button::new("📋 JSON"))
                            .on_hover_text("Salin laporan JSON ke clipboard")
                            .clicked()
                        {
                            if let Some(st_arc) = self.current_state() {
                                if let Ok(st) = st_arc.lock() {
                                    let j = report_doctor::build_json_report(&st, &self.dns, &self.asn);
                                    ctx.copy_text(j);
                                    self.notice = Some(("Report JSON disalin ke clipboard.".into(), false));
                                }
                            }
                        }
                        if ui
                            .add_enabled(has_data, egui::Button::new("📋 CSV"))
                            .clicked()
                        {
                            if let Some(st_arc) = self.current_state() {
                                if let Ok(st) = st_arc.lock() {
                                    let csv = report_doctor::build_csv_report(&st, &self.dns, &self.asn);
                                    ctx.copy_text(csv);
                                    self.notice = Some(("Report CSV disalin ke clipboard.".into(), false));
                                }
                            }
                        }
                        if ui
                            .add_enabled(has_data, egui::Button::new("📋 TXT"))
                            .clicked()
                        {
                            if let Some(st_arc) = self.current_state() {
                                if let Ok(st) = st_arc.lock() {
                                    let txt = report_doctor::build_text_report(&st, &self.dns, &self.asn, true);
                                    ctx.copy_text(txt);
                                    self.notice = Some(("Report TXT disalin ke clipboard.".into(), false));
                                }
                            }
                        }
                        let is_rec = self.rec_stop.is_some();
                        if is_rec {
                            let stop_rec = egui::Button::new(
                                RichText::new("⏹ Stop Rec").color(Color32::WHITE).strong(),
                            )
                            .fill(Color32::from_rgb(195, 55, 55));
                            if ui.add(stop_rec).clicked() {
                                if let Some(flag) = self.rec_stop.take() {
                                    flag.store(true, Ordering::Relaxed);
                                }
                                if let Some(p) = self.rec_path.take() {
                                    self.notice = Some((format!("Rekaman disimpan: {}", p), false));
                                }
                            }
                        } else if ui
                            .add_enabled(active, egui::Button::new("⏺ Rec"))
                            .on_hover_text("Rekam sesi MTR ke file JSONL (--mtr-replay)")
                            .clicked()
                        {
                            if let Some(st_arc) = self.current_state() {
                                let ts = Local::now().format("%Y%m%d_%H%M%S");
                                let dir = std::env::var("HOME")
                                    .or_else(|_| std::env::var("USERPROFILE"))
                                    .map(std::path::PathBuf::from)
                                    .unwrap_or_else(|_| std::path::PathBuf::from("."));
                                let full = dir.join(format!("mtr-record-{}.jsonl", ts));
                                let flag = Arc::new(AtomicBool::new(false));
                                match report_doctor::spawn_recorder_thread(
                                    st_arc,
                                    Arc::clone(&flag),
                                    full.clone(),
                                ) {
                                    Ok(_) => {
                                        self.rec_stop = Some(flag);
                                        self.rec_path = Some(full.display().to_string());
                                        self.notice = Some((
                                            format!("Merekam sesi ke {}...", full.display()),
                                            false,
                                        ));
                                    }
                                    Err(e) => {
                                        self.notice = Some((e, true));
                                    }
                                }
                            }
                        }
                    });
                });

                ui.add_space(6.0);

                // Row 2: Probe options & display mode tabs
                ui.horizontal_wrapped(|ui| {
                    ui.label("IP:");
                    egui::ComboBox::from_id_salt("ip_ver_combo")
                        .selected_text(match self.ip_version {
                            IpVersion::Auto => "Auto",
                            IpVersion::V4 => "IPv4",
                            IpVersion::V6 => "IPv6",
                        })
                        .width(62.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.ip_version, IpVersion::Auto, "Auto");
                            ui.selectable_value(&mut self.ip_version, IpVersion::V4, "IPv4");
                            ui.selectable_value(&mut self.ip_version, IpVersion::V6, "IPv6");
                        });

                    ui.separator();

                    let mut flag_changed = false;
                    flag_changed |= ui.checkbox(&mut self.resolve_dns, "DNS").changed();
                    flag_changed |= ui.checkbox(&mut self.show_ips, "Show IP").changed();
                    flag_changed |= ui.checkbox(&mut self.show_asn, "ASN").changed();
                    if flag_changed {
                        self.sync_live_flags();
                    }
                    ui.checkbox(&mut self.show_geo_isp, "ISP/Geo");

                    ui.separator();

                    ui.label("Interval:");
                    ui.add(
                        egui::DragValue::new(&mut self.interval_secs)
                            .speed(0.1)
                            .range(0.2..=30.0)
                            .suffix("s")
                            .fixed_decimals(1),
                    );

                    ui.label("Size:");
                    egui::ComboBox::from_id_salt("mtr_psize_combo")
                        .selected_text(format!("{}B", self.packet_size))
                        .width(68.0)
                        .show_ui(ui, |ui| {
                            for (lbl, sz) in [
                                ("64B (Default)", 64usize),
                                ("512B", 512),
                                ("1472B (MTU)", 1472),
                                ("1500B", 1500),
                                ("9000B (Jumbo)", 9000),
                            ] {
                                ui.selectable_value(&mut self.packet_size, sz, lbl);
                            }
                        });

                    ui.label("Burst:");
                    egui::ComboBox::from_id_salt("mtr_burst_combo")
                        .selected_text(format!("{}x", self.burst_count))
                        .width(50.0)
                        .show_ui(ui, |ui| {
                            for (lbl, b) in [("1x", 1u8), ("3x", 3), ("5x", 5), ("10x", 10)] {
                                ui.selectable_value(&mut self.burst_count, b, lbl);
                            }
                        });

                    ui.label("Spike:");
                    ui.add(
                        egui::DragValue::new(&mut self.spike_threshold_ms)
                            .speed(5.0)
                            .range(10.0..=500.0)
                            .suffix("ms")
                            .fixed_decimals(0),
                    );

                    ui.label("TTL:");
                    ui.add(egui::DragValue::new(&mut self.max_ttl).range(1..=64));

                    ui.label("Timeout:");
                    ui.add(
                        egui::DragValue::new(&mut self.timeout_secs)
                            .speed(0.1)
                            .range(0.2..=10.0)
                            .suffix("s")
                            .fixed_decimals(1),
                    );

                    ui.separator();

                    ui.selectable_value(&mut self.view_mode, ViewMode::Table, "Tabel");
                    ui.selectable_value(&mut self.view_mode, ViewMode::Bars, "Latency Bar");
                    ui.selectable_value(&mut self.view_mode, ViewMode::History, "Riwayat");
                });
                }
                AppTab::Dig => {
                    let querying = self.dig.is_querying();
                    // Row 1: Domain/IP, Type, Server, Query button
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(if self.dig.reverse_mode { "IP (-x):" } else { "Domain:" })
                                .strong(),
                        );
                        let te = ui.add_sized(
                            [210.0, 24.0],
                            egui::TextEdit::singleline(&mut self.dig.domain_input).hint_text(
                                if self.dig.reverse_mode {
                                    "8.8.8.8 atau 2001:4860:4860::8888"
                                } else {
                                    "google.com"
                                },
                            ),
                        );
                        if te.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && !querying
                        {
                            self.dig.start_query();
                        }

                        egui::ComboBox::from_id_salt("dig_recent_combo")
                            .selected_text("Riwayat")
                            .width(82.0)
                            .show_ui(ui, |ui| {
                                let list = self.dig.recent_domains.clone();
                                for item in list {
                                    if ui
                                        .selectable_label(self.dig.domain_input == item, &item)
                                        .clicked()
                                    {
                                        self.dig.domain_input = item;
                                    }
                                }
                            });

                        ui.add_enabled_ui(!self.dig.reverse_mode, |ui| {
                            ui.label("Type:");
                            egui::ComboBox::from_id_salt("dig_type_combo")
                                .selected_text(&self.dig.record_type)
                                .width(78.0)
                                .show_ui(ui, |ui| {
                                    for &rt in dig::ALL_RECORD_TYPES {
                                        ui.selectable_value(
                                            &mut self.dig.record_type,
                                            rt.to_string(),
                                            rt,
                                        );
                                    }
                                });
                        });

                        ui.label("@Server:");
                        ui.add_sized(
                            [115.0, 24.0],
                            egui::TextEdit::singleline(&mut self.dig.server_input)
                                .hint_text("System DNS"),
                        );
                        egui::ComboBox::from_id_salt("dig_server_presets")
                            .selected_text("Preset")
                            .width(72.0)
                            .show_ui(ui, |ui| {
                                for (lbl, val) in [
                                    ("System DNS", ""),
                                    ("Cloudflare (1.1.1.1)", "1.1.1.1"),
                                    ("Google (8.8.8.8)", "8.8.8.8"),
                                    ("Quad9 (9.9.9.9)", "9.9.9.9"),
                                    ("OpenDNS (208.67.222.222)", "208.67.222.222"),
                                ] {
                                    if ui
                                        .selectable_label(self.dig.server_input == val, lbl)
                                        .clicked()
                                    {
                                        self.dig.server_input = val.to_string();
                                    }
                                }
                            });

                        let query_btn = egui::Button::new(
                            RichText::new(if querying { "⏳ Query..." } else { "🔎 Query" })
                                .color(Color32::WHITE)
                                .strong(),
                        )
                        .fill(Color32::from_rgb(38, 145, 78));
                        if ui.add_enabled(!querying, query_btn).clicked() {
                            self.dig.start_query();
                        }

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let has_dig = self.dig.current_formatted().is_some();
                            if ui
                                .add_enabled(has_dig, egui::Button::new("📋 Copy Output"))
                                .clicked()
                            {
                                if let Some(txt) = self.dig.current_formatted() {
                                    ctx.copy_text(txt);
                                    self.notice =
                                        Some(("Output dig disalin ke clipboard.".into(), false));
                                }
                            }
                        });
                    });

                    ui.add_space(6.0);

                    // Row 2: Dig flags & view switcher
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut self.dig.reverse_mode, "-x");
                        ui.checkbox(&mut self.dig.use_tcp, "+tcp");
                        ui.checkbox(&mut self.dig.trace_mode, "+trace");
                        ui.checkbox(&mut self.dig.nssearch_mode, "+nssearch");
                        ui.checkbox(&mut self.dig.dnssec, "+dnssec");
                        ui.checkbox(&mut self.dig.nsid, "+nsid");
                        ui.checkbox(&mut self.dig.short_mode, "+short");
                        ui.checkbox(&mut self.dig.identify, "+identify");
                        ui.checkbox(&mut self.dig.multiline, "+multiline");
                        ui.checkbox(&mut self.dig.yaml_mode, "+yaml");
                        ui.checkbox(&mut self.dig.expandaaaa, "+expandaaaa");
                        ui.checkbox(&mut self.dig.unknownformat, "+unknown");
                        ui.checkbox(&mut self.dig.qr_mode, "+qr");
                        ui.checkbox(&mut self.dig.usec_mode, "-u");
                        ui.checkbox(&mut self.dig.ttl_units, "+ttlunits");
                        ui.checkbox(&mut self.dig.recurse, "+recurse");

                        ui.separator();

                        ui.label("+subnet:");
                        ui.add_sized(
                            [95.0, 20.0],
                            egui::TextEdit::singleline(&mut self.dig.subnet_input)
                                .hint_text("1.2.3.0/24"),
                        );

                        ui.label("Port:");
                        ui.add(egui::DragValue::new(&mut self.dig.port).range(1..=65535));
                        ui.label("Timeout:");
                        ui.add(
                            egui::DragValue::new(&mut self.dig.timeout_secs)
                                .speed(0.5)
                                .range(0.5..=20.0)
                                .suffix("s")
                                .fixed_decimals(1),
                        );

                        ui.separator();

                        ui.selectable_value(&mut self.dig.view_raw, false, "Tabel");
                        ui.selectable_value(&mut self.dig.view_raw, true, "Raw dig");
                    });
                }
                AppTab::Nmap => {
                    let scanning = self.nmap.is_scanning();
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Target:").strong());
                        let te = ui.add_sized(
                            [220.0, 24.0],
                            egui::TextEdit::singleline(&mut self.nmap.target_input)
                                .hint_text("IP / Host / CIDR (mis. 192.168.1.0/24)"),
                        );
                        if te.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && !scanning
                        {
                            self.nmap.start_scan();
                        }

                        egui::ComboBox::from_id_salt("nmap_recent_combo")
                            .selected_text("Riwayat")
                            .width(82.0)
                            .show_ui(ui, |ui| {
                                let list = self.nmap.recent_targets.clone();
                                for item in list {
                                    if ui
                                        .selectable_label(self.nmap.target_input == item, &item)
                                        .clicked()
                                    {
                                        self.nmap.target_input = item;
                                    }
                                }
                            });

                        ui.add_enabled_ui(!self.nmap.ping_scan, |ui| {
                            ui.label("Ports:");
                            ui.add_sized(
                                [115.0, 24.0],
                                egui::TextEdit::singleline(&mut self.nmap.port_spec)
                                    .hint_text("top100 / 22,80,443"),
                            );
                            egui::ComboBox::from_id_salt("nmap_port_presets")
                                .selected_text("Preset")
                                .width(72.0)
                                .show_ui(ui, |ui| {
                                    for (lbl, val) in [
                                        ("Top 100", "top100"),
                                        ("Fast (-F, Top 30)", "top30"),
                                        ("Web (80,443,8080,8443)", "80,443,8000,8080,8443"),
                                        ("Infra (22,53,80,443,3306,5432,6379)", "22,53,80,443,3306,5432,6379,27017"),
                                        ("1-1024", "1-1024"),
                                    ] {
                                        if ui
                                            .selectable_label(self.nmap.port_spec == val, lbl)
                                            .clicked()
                                        {
                                            self.nmap.port_spec = val.to_string();
                                        }
                                    }
                                });
                        });

                        if scanning {
                            let stop_btn = egui::Button::new(
                                RichText::new("⏹ Stop").color(Color32::WHITE).strong(),
                            )
                            .fill(Color32::from_rgb(195, 55, 55));
                            if ui.add_sized([78.0, 24.0], stop_btn).clicked() {
                                self.nmap.stop_scan();
                            }
                        } else {
                            let scan_btn = egui::Button::new(
                                RichText::new("🛡 Scan").color(Color32::WHITE).strong(),
                            )
                            .fill(Color32::from_rgb(38, 145, 78));
                            if ui.add_sized([78.0, 24.0], scan_btn).clicked() {
                                self.nmap.start_scan();
                            }
                        }

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let has_out = self.nmap.current_formatted().is_some();
                            if ui
                                .add_enabled(has_out, egui::Button::new("📋 Copy Output"))
                                .clicked()
                            {
                                if let Some(txt) = self.nmap.current_formatted() {
                                    ctx.copy_text(txt);
                                    self.notice =
                                        Some(("Output nmap disalin ke clipboard.".into(), false));
                                }
                            }
                        });
                    });

                    ui.add_space(6.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut self.nmap.service_version, "-sV");
                        ui.checkbox(&mut self.nmap.script_scan, "-sC (Scripts)");
                        ui.checkbox(&mut self.nmap.os_detect, "-O (OS)");
                        ui.checkbox(&mut self.nmap.scan_udp, "-sU (UDP)");
                        ui.checkbox(&mut self.nmap.ping_scan, "-sn (Ping)");
                        ui.checkbox(&mut self.nmap.skip_discovery, "-Pn");
                        ui.checkbox(&mut self.nmap.show_reason, "--reason");
                        ui.checkbox(&mut self.nmap.open_only, "--open");
                        ui.checkbox(&mut self.nmap.sequential, "-r");

                        ui.separator();

                        ui.label("Timing:");
                        egui::ComboBox::from_id_salt("nmap_timing_combo")
                            .selected_text(format!("T{}", self.nmap.timing))
                            .width(65.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.nmap.timing, 2, "T2 Polite");
                                ui.selectable_value(&mut self.nmap.timing, 3, "T3 Normal");
                                ui.selectable_value(&mut self.nmap.timing, 4, "T4 Fast");
                                ui.selectable_value(&mut self.nmap.timing, 5, "T5 Insane");
                            });

                        ui.separator();

                        ui.selectable_value(&mut self.nmap.view_raw, false, "Tabel");
                        ui.selectable_value(&mut self.nmap.view_raw, true, "Raw nmap");
                    });
                }
                AppTab::Tools => {
                    // Row 1: Sub-tool pill switcher
                    ui.horizontal_wrapped(|ui| {
                        for (sub, lbl) in [
                            (ToolSubTab::Ssl, "🔒 SSL/TLS Analyzer"),
                            (ToolSubTab::Routes, "🗺 Routing Table"),
                            (ToolSubTab::Whois, "📋 WHOIS"),
                            (ToolSubTab::IpCalc, "🧮 IP Calculator"),
                        ] {
                            if nav_pill_button(ui, lbl, self.tools.sub == sub, active_accent) {
                                self.tools.sub = sub;
                                if sub == ToolSubTab::Routes {
                                    self.tools.refresh_routes();
                                }
                            }
                        }
                    });
                    ui.add_space(6.0);
                    // Row 2: Active sub-tool controls
                    match self.tools.sub {
                        ToolSubTab::Ssl => {
                            let busy = self.tools.is_busy();
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Host:").strong());
                                let te = ui.add_sized(
                                    [240.0, 24.0],
                                    egui::TextEdit::singleline(&mut self.tools.ssl_host)
                                        .hint_text("cloudflare.com"),
                                );
                                if te.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                    && !busy
                                {
                                    self.tools.start_ssl();
                                }
                                ui.label("Port:");
                                ui.add(egui::DragValue::new(&mut self.tools.ssl_port).range(1..=65535));
                                let btn = egui::Button::new(
                                    RichText::new(if busy { "⏳ Menganalisis..." } else { "🔒 Analyze SSL" })
                                        .color(Color32::WHITE)
                                        .strong(),
                                )
                                .fill(Color32::from_rgb(38, 145, 78));
                                if ui.add_enabled(!busy, btn).clicked() {
                                    self.tools.start_ssl();
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    let txt = self.tools.ssl_phase.lock().ok().and_then(|p| match &*p {
                                        SslPhase::Done(r) => Some(r.formatted.clone()),
                                        _ => None,
                                    });
                                    if ui.add_enabled(txt.is_some(), egui::Button::new("📋 Copy Report")).clicked() {
                                        if let Some(t) = txt {
                                            ctx.copy_text(t);
                                            self.notice = Some(("SSL/TLS report disalin ke clipboard.".into(), false));
                                        }
                                    }
                                });
                            });
                        }
                        ToolSubTab::Routes => {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Interface:").strong());
                                egui::ComboBox::from_id_salt("route_iface_combo")
                                    .selected_text(&self.tools.route_iface_filter)
                                    .width(150.0)
                                    .show_ui(ui, |ui| {
                                        ui.selectable_value(&mut self.tools.route_iface_filter, "ALL".into(), "ALL (Semua)");
                                        for iface in self.tools.routes.by_interface.keys() {
                                            ui.selectable_value(&mut self.tools.route_iface_filter, iface.clone(), iface);
                                        }
                                    });
                                if ui.button("↻ Refresh").clicked() {
                                    self.tools.refresh_routes();
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.button("📋 Copy Table").clicked() {
                                        ctx.copy_text(self.tools.routes.formatted.clone());
                                        self.notice = Some(("Routing table disalin ke clipboard.".into(), false));
                                    }
                                });
                            });
                        }
                        ToolSubTab::Whois => {
                            let busy = self.tools.is_busy();
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Domain / IP / ASN:").strong());
                                let te = ui.add_sized(
                                    [220.0, 24.0],
                                    egui::TextEdit::singleline(&mut self.tools.whois_query)
                                        .hint_text("1.1.1.1 atau google.com"),
                                );
                                if te.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                    && !busy
                                {
                                    self.tools.start_whois();
                                }
                                ui.label("@Server:");
                                ui.add_sized(
                                    [140.0, 24.0],
                                    egui::TextEdit::singleline(&mut self.tools.whois_server)
                                        .hint_text("Auto (IANA)"),
                                );
                                let btn = egui::Button::new(
                                    RichText::new(if busy { "⏳ Query..." } else { "📋 WHOIS" })
                                        .color(Color32::WHITE)
                                        .strong(),
                                )
                                .fill(Color32::from_rgb(38, 145, 78));
                                if ui.add_enabled(!busy, btn).clicked() {
                                    self.tools.start_whois();
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    let raw = self.tools.whois_phase.lock().ok().and_then(|p| match &*p {
                                        WhoisPhase::Done(r) => Some(r.raw.clone()),
                                        _ => None,
                                    });
                                    if ui.add_enabled(raw.is_some(), egui::Button::new("📋 Copy WHOIS")).clicked() {
                                        if let Some(t) = raw {
                                            ctx.copy_text(t);
                                            self.notice = Some(("Hasil WHOIS disalin ke clipboard.".into(), false));
                                        }
                                    }
                                });
                            });
                        }
                        ToolSubTab::IpCalc => {
                            let is_v6 = self.tools.ipcalc_input.contains(':');
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("IP / CIDR:").strong());
                                ui.add_sized(
                                    [220.0, 24.0],
                                    egui::TextEdit::singleline(&mut self.tools.ipcalc_input)
                                        .hint_text("192.168.1.10/24 atau 2001:db8::/32"),
                                );
                                for preset in [
                                    "192.168.1.10/24",
                                    "10.0.0.1/16",
                                    "2001:db8::/32",
                                    "2001:db8:abcd::/48",
                                    "2001:db8:abcd:1200::/56",
                                ] {
                                    if ui.button(preset).clicked() {
                                        self.tools.ipcalc_input = preset.to_string();
                                        if preset.contains(':') {
                                            self.tools.ipcalc_split = if preset.ends_with("/32") {
                                                Some(48)
                                            } else if preset.ends_with("/48") {
                                                Some(56)
                                            } else {
                                                Some(64)
                                            };
                                        } else {
                                            self.tools.ipcalc_split = Some(29);
                                        }
                                    }
                                }
                                ui.separator();
                                ui.label("Split:");
                                let split_choices: &[u32] = if is_v6 {
                                    &[36, 40, 44, 48, 52, 56, 60, 64]
                                } else {
                                    &[25, 26, 27, 28, 29, 30]
                                };
                                for &sp in split_choices {
                                    let selected = self.tools.ipcalc_split == Some(sp);
                                    if ui.selectable_label(selected, format!("/{}", sp)).clicked() {
                                        self.tools.ipcalc_split = Some(sp);
                                    }
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.button("📋 Copy").clicked() {
                                        if let Ok(r) = net_tools::calculate_ip_with_split(
                                            &self.tools.ipcalc_input,
                                            self.tools.ipcalc_split,
                                        ) {
                                            ctx.copy_text(r.formatted);
                                            self.notice = Some(("Hasil IP Calculator disalin ke clipboard.".into(), false));
                                        }
                                    }
                                });
                            });
                        }
                    }
                }
            });

        // Doctor self-check modal window
        let mut close_doctor = false;
        if let Some(ref rep) = self.doctor_report {
            let mut open = true;
            egui::Window::new("🩺 mtr-rs Doctor — Pemeriksaan Lingkungan")
                .open(&mut open)
                .default_width(640.0)
                .default_height(360.0)
                .resizable(true)
                .show(ctx, |ui| {
                    let mut text = rep.clone();
                    egui::ScrollArea::vertical()
                        .max_height(280.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut text)
                                    .font(FontId::monospace(12.5))
                                    .desired_width(f32::INFINITY)
                                    .interactive(true),
                            );
                        });
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("📋 Copy").clicked() {
                            ctx.copy_text(rep.clone());
                            self.notice = Some(("Hasil Doctor disalin ke clipboard.".into(), false));
                        }
                        if ui.button("Tutup").clicked() {
                            close_doctor = true;
                        }
                    });
                });
            if !open {
                close_doctor = true;
            }
        }
        if close_doctor {
            self.doctor_report = None;
        }

        // Help / Query Format Guide modal window
        if self.show_help {
            let mut open = true;
            let mut close_help = false;
            let mut try_target: Option<String> = None;
            let mut copy_text_req: Option<String> = None;
            let dark = self.dark_mode;
            let card_bg = if dark {
                Color32::from_rgb(26, 31, 41)
            } else {
                Color32::from_rgb(245, 247, 250)
            };
            let card_stroke = if dark {
                Color32::from_rgb(52, 60, 76)
            } else {
                Color32::from_rgb(214, 220, 230)
            };
            let label_accent = if dark {
                Color32::from_rgb(96, 165, 250)
            } else {
                Color32::from_rgb(37, 99, 235)
            };
            let code_color = if dark {
                Color32::from_rgb(167, 243, 208)
            } else {
                Color32::from_rgb(6, 95, 70)
            };
            let muted_color = if dark {
                Color32::from_rgb(156, 163, 175)
            } else {
                Color32::from_rgb(100, 116, 139)
            };

            struct HelpEntry<'a> {
                query: &'a str,
                where_hint: &'a str,
                examples: &'a [&'a str],
                description: &'a str,
                try_mtr: Option<&'a str>,
            }

            let entries: &[HelpEntry] = &[
                HelpEntry {
                    query: "mtr IP | HOST",
                    where_hint: "GUI: tab MTR Traceroute  |  CLI: mtr-rs <TARGET>",
                    examples: &[
                        "1.1.1.1",
                        "example.com",
                        "mtr-rs -4 1.1.1.1",
                        "mtr-rs -6 google.com",
                        "mtr-rs -r -w -z -b -c 5 fb.com",
                    ],
                    description: "Full MTR traceroute & monitoring latency/loss/jitter per hop (IPv4 & IPv6). Di GUI ketik IP/domain di kolom Target, pilih IP Auto/IPv4/IPv6, lalu klik Start.",
                    try_mtr: Some("1.1.1.1"),
                },
                HelpEntry {
                    query: "tcp MTR: IP:PORT",
                    where_hint: "GUI: kolom Target MTR  |  CLI: mtr-rs <IP:PORT> atau -T -P <PORT>",
                    examples: &[
                        "103.250.11.168:22020",
                        "[2607:f8b0::2]:80",
                        "example.com:443",
                        "mtr-rs -T -P 22020 103.250.11.168",
                    ],
                    description: "TCP traceroute tanpa root + deteksi status port tujuan (OPEN / CLOSED / FILTERED) langsung di header (backend: tcp:<PORT> [OPEN]). Format IP:PORT otomatis mengaktifkan mode TCP.",
                    try_mtr: Some("1.1.1.1:443"),
                },
                HelpEntry {
                    query: "tcp IP:PORT  |  tcp6 HOST:PORT",
                    where_hint: "CLI: mtr-rs tcp <TARGET>  /  mtr-rs tcp6 <TARGET>",
                    examples: &[
                        "mtr-rs tcp 103.250.11.168:22020",
                        "mtr-rs tcp [2607:f8b0::2]:80",
                        "mtr-rs tcp example.com:443",
                        "mtr-rs tcp example.com",
                        "mtr-rs tcp6 google.com:443",
                    ],
                    description: "TCP port accessibility & latency test. Pastikan ada service yang LISTENING di port tujuan. Jika PORT dikosongkan, default port 80 digunakan. Gunakan alias tcp6 (atau -6) untuk paksa IPv6.",
                    try_mtr: None,
                },
                HelpEntry {
                    query: "nmap TARGET  (Port & Service Scan)",
                    where_hint: "GUI: tab Port Scan (nmap)  |  CLI: mtr-rs nmap <OPTIONS> <TARGET>",
                    examples: &[
                        "mtr-rs nmap -p 22020 103.250.11.168",
                        "mtr-rs nmap -sV -p 22,80,443 example.com",
                        "mtr-rs nmap -F --open 192.168.1.1",
                        "mtr-rs nmap -sn 192.168.1.0/24",
                    ],
                    description: "Pemindaian port TCP Connect, deteksi service/banner (-sV), dan host discovery (-sn) tanpa root. Mendukung single IP, CIDR (/20-/32), dan rentang IP.",
                    try_mtr: None,
                },
                HelpEntry {
                    query: "dig [@NAMESERVER] HOST [TYPE]",
                    where_hint: "GUI: tab DNS Lookup (dig)  |  CLI: mtr-rs dig ...",
                    examples: &[
                        "mtr-rs dig @8.8.8.8 example.com A",
                        "mtr-rs dig @1.0.0.1 -x 1.1.1.1",
                        "mtr-rs dig example.com AAAA",
                        "mtr-rs dig example.com",
                        "mtr-rs dig github.com +trace",
                    ],
                    description: "DNS record lookup (RFC 1035 / EDNS0). Supported TYPEs: A, AAAA, CNAME, TXT, MX, NS, PTR, CAA, SOA, SRV, DNSKEY, HTTPS, ANY. Default TYPE = A, mendukung +tcp, +dnssec, +trace, +short.",
                    try_mtr: None,
                },
                HelpEntry {
                    query: "ssl | whois | route | ipcalc",
                    where_hint: "GUI: tab Tools  |  CLI: mtr-rs <subcommand> ...",
                    examples: &[
                        "mtr-rs ssl example.com:443",
                        "mtr-rs whois 103.250.11.168",
                        "mtr-rs route",
                        "mtr-rs ipcalc 192.168.1.0/24 /29",
                    ],
                    description: "Utilitas jaringan bawaan: cek sertifikat SSL/TLS, WHOIS domain/IP/ASN, tabel routing lokal per interface, dan kalkulator subnet/CIDR.",
                    try_mtr: None,
                },
            ];

            egui::Window::new("❓ Help — Panduan Format Query & Penggunaan mtr-rs")
                .open(&mut open)
                .default_width(720.0)
                .default_height(520.0)
                .resizable(true)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Query format:")
                                .strong()
                                .color(label_accent),
                        );
                        ui.label(
                            RichText::new("<COMMAND> <SUBJECT>  (atau langsung ketik IP / HOST / IP:PORT di kolom Target GUI)")
                                .monospace()
                                .size(12.0),
                        );
                    });
                    ui.add_space(6.0);

                    egui::ScrollArea::vertical()
                        .max_height(430.0)
                        .show(ui, |ui| {
                            for entry in entries {
                                egui::Frame::none()
                                    .fill(card_bg)
                                    .stroke(Stroke::new(1.0_f32, card_stroke))
                                    .rounding(egui::Rounding::same(6.0))
                                    .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new("QUERY:")
                                                    .strong()
                                                    .small()
                                                    .color(label_accent),
                                            );
                                            ui.label(
                                                RichText::new(entry.query)
                                                    .monospace()
                                                    .strong()
                                                    .size(13.0),
                                            );
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if let Some(sample) = entry.try_mtr {
                                                        if ui
                                                            .small_button("▶ Coba di MTR")
                                                            .on_hover_text(format!(
                                                                "Isi Target '{}' & jalankan MTR",
                                                                sample
                                                            ))
                                                            .clicked()
                                                        {
                                                            try_target = Some(sample.to_string());
                                                        }
                                                    }
                                                    if ui
                                                        .small_button("📋 Copy")
                                                        .on_hover_text("Salin contoh pertama")
                                                        .clicked()
                                                    {
                                                        if let Some(first) = entry.examples.first()
                                                        {
                                                            copy_text_req =
                                                                Some((*first).to_string());
                                                        }
                                                    }
                                                },
                                            );
                                        });
                                        ui.label(
                                            RichText::new(entry.where_hint)
                                                .small()
                                                .color(muted_color),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new("EXAMPLES:")
                                                .strong()
                                                .small()
                                                .color(label_accent),
                                        );
                                        for ex in entry.examples {
                                            ui.label(
                                                RichText::new(format!("  {}", ex))
                                                    .monospace()
                                                    .size(12.0)
                                                    .color(code_color),
                                            );
                                        }
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new("DESCRIPTION:")
                                                .strong()
                                                .small()
                                                .color(label_accent),
                                        );
                                        ui.label(RichText::new(entry.description).size(12.0));
                                    });
                                ui.add_space(6.0);
                            }
                        });

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Tip: Ctrl+/Ctrl-/Ctrl+0 untuk zoom font • Klik '🩺 Doctor' untuk cek koneksi & backend.")
                                .small()
                                .color(muted_color),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Tutup").clicked() {
                                close_help = true;
                            }
                        });
                    });
                });

            if let Some(t) = copy_text_req {
                ctx.copy_text(t.clone());
                self.notice = Some((format!("Disalin ke clipboard: {}", t), false));
            }
            if let Some(t) = try_target {
                self.active_tab = AppTab::Mtr;
                self.target_input = t;
                self.start_probe();
                close_help = true;
            }
            if !open || close_help {
                self.show_help = false;
            }
        }

        // Bottom status bar
        egui::TopBottomPanel::bottom("bottom_panel")
            .frame(egui::Frame::side_top_panel(&ctx.style()).inner_margin(egui::Margin::symmetric(10.0, 5.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("mtr-rs GUI v{}", VERSION))
                            .small()
                            .weak(),
                    );
                    if let Ok(w) = self.wifi_info.lock() {
                        if let Some(ref wifi) = *w {
                            ui.separator();
                            ui.label(
                                RichText::new(format!("📶 Wi-Fi: {}", wifi.summary()))
                                    .small()
                                    .monospace()
                                    .color(active_accent),
                            );
                        }
                    }
                    if let Some((msg, is_err)) = &self.notice {
                        ui.separator();
                        let col = if *is_err {
                            Color32::from_rgb(235, 95, 95)
                        } else {
                            Color32::from_rgb(80, 195, 120)
                        };
                        ui.label(RichText::new(msg).small().color(col));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let ts = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                        ui.label(RichText::new(ts).small().weak().monospace());
                    });
                });
            });

        // Main central area
        egui::CentralPanel::default().show(ctx, |ui| {
            if self.active_tab == AppTab::Dig {
                render_dig_panel(ui, &self.dig);
                return;
            }
            if self.active_tab == AppTab::Nmap {
                render_nmap_panel(ui, &self.nmap);
                return;
            }
            if self.active_tab == AppTab::Tools {
                render_tools_panel(ui, &self.tools, active_accent);
                return;
            }

            let phase_snapshot = {
                let p = self.phase.lock().unwrap();
                match &*p {
                    SessionPhase::Idle => (0u8, None, None),
                    SessionPhase::Resolving(t) => (1u8, Some(t.clone()), None),
                    SessionPhase::Running(st) => (2u8, None, Some(Arc::clone(st))),
                    SessionPhase::Stopped(st) => (3u8, None, Some(Arc::clone(st))),
                    SessionPhase::Error(e) => (4u8, Some(e.clone()), None),
                }
            };

            match phase_snapshot {
                (0, _, _) => {
                    let mut quick_pick: Option<String> = None;
                    ui.centered_and_justified(|ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(55.0);
                            egui::Frame::group(ui.style())
                                .rounding(egui::Rounding::same(14.0))
                                .inner_margin(egui::Margin::symmetric(32.0, 26.0))
                                .show(ui, |ui| {
                                    ui.vertical_centered(|ui| {
                                        ui.label(
                                            RichText::new("🌐 My Traceroute (mtr-rs)")
                                                .size(21.0)
                                                .strong(),
                                        );
                                        ui.add_space(6.0);
                                        ui.label("Lacak rute jaringan, latensi, packet loss, dan ASN secara real-time.");
                                        ui.add_space(12.0);
                                        ui.label(RichText::new("Coba cepat:").small().weak());
                                        ui.add_space(4.0);
                                        ui.horizontal(|ui| {
                                            for host in ["1.1.1.1", "8.8.8.8", "google.com", "cloudflare.com"] {
                                                if ui
                                                    .add(
                                                        egui::Button::new(RichText::new(host).monospace())
                                                            .rounding(egui::Rounding::same(14.0)),
                                                    )
                                                    .clicked()
                                                {
                                                    quick_pick = Some(host.to_string());
                                                }
                                            }
                                        });
                                        ui.add_space(12.0);
                                        #[cfg(windows)]
                                        let hint = "Menggunakan Windows Native ICMP API (iphlpapi.dll) tanpa memerlukan hak Administrator.";
                                        #[cfg(unix)]
                                        let hint = "Menggunakan Linux ICMP (raw / dgram IP_RECVERR / ping) tanpa memerlukan hak root.";
                                        ui.label(RichText::new(hint).small().weak());
                                    });
                                });
                        });
                    });
                    if let Some(h) = quick_pick {
                        self.target_input = h;
                        self.start_probe();
                    }
                }
                (1, Some(target), _) => {
                    ui.centered_and_justified(|ui| {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(format!("Melakukan resolusi DNS untuk '{}'...", target));
                        });
                    });
                }
                (4, Some(err), _) => {
                    ui.add_space(20.0);
                    egui::Frame::group(ui.style())
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(210, 75, 75)))
                        .inner_margin(12.0)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("Error: {}", err))
                                    .color(Color32::from_rgb(235, 95, 95))
                                    .strong(),
                            );
                        });
                }
                (kind, _, Some(st_arc)) => {
                    let is_running = kind == 2;
                    let st = st_arc.lock().unwrap();

                    // Session info banner
                    egui::Frame::group(ui.style())
                        .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                let (badge_txt, badge_col) = if !is_running {
                                    ("STOPPED", Color32::from_rgb(150, 150, 150))
                                } else if st.paused {
                                    ("PAUSED", Color32::from_rgb(230, 175, 45))
                                } else {
                                    ("RUNNING", Color32::from_rgb(55, 190, 105))
                                };

                                ui.label(RichText::new(format!("● {}", badge_txt)).color(badge_col).strong());
                                ui.separator();
                                ui.label(
                                    RichText::new(format!(
                                        "{} ({})  →  {} ({})",
                                        st.local_host, st.local_ip, st.target_host, st.target_ip
                                    ))
                                    .monospace()
                                    .strong(),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "Backend: {}  |  Cycles: {}",
                                            st.backend_name, st.cycles
                                        ))
                                        .small()
                                        .monospace()
                                        .weak(),
                                    );
                                });
                            });
                        });

                    ui.add_space(6.0);

                    match self.view_mode {
                        ViewMode::Table => draw_table_view(
                            ui,
                            &st,
                            &self.dns,
                            &self.asn,
                            self.dark_mode,
                            self.show_geo_isp,
                            self.spike_threshold_ms,
                            self.sparkline_theme,
                            active_accent,
                        ),
                        ViewMode::Bars => draw_bars_view(ui, &st, &self.dns, &self.asn),
                        ViewMode::History => draw_history_view(ui, &st, &self.dns, &self.asn),
                    }
                }
                _ => {}
            }
        });
    }
}

fn draw_table_view(
    ui: &mut egui::Ui,
    st: &MtrState,
    dns: &DnsCache,
    asn: &AsnCache,
    dark_mode: bool,
    show_geo_isp: bool,
    spike_threshold_ms: f64,
    sparkline_theme: SparklineTheme,
    active_accent: Color32,
) {
    let visible = st.visible_hops();
    let mono = FontId::monospace(13.0);
    let header_bg = if dark_mode {
        Color32::from_rgb(38, 42, 52)
    } else {
        Color32::from_rgb(225, 230, 238)
    };

    let mut headers: Vec<&str> = vec!["#"];
    if st.show_asn {
        headers.push("ASN");
    }
    if show_geo_isp {
        headers.push("ISP / Lokasi");
    }
    headers.extend([
        "Host / IP",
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
        "Sparkline",
    ]);

    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("mtr_hop_table")
                .num_columns(headers.len())
                .striped(true)
                .spacing(Vec2::new(8.0, 5.0))
                .min_col_width(38.0)
                .show(ui, |ui| {
                    for h in &headers {
                        egui::Frame::none()
                            .fill(header_bg)
                            .inner_margin(egui::Margin::symmetric(4.0, 3.0))
                            .show(ui, |ui| {
                                ui.label(RichText::new(*h).font(mono.clone()).strong());
                            });
                    }
                    ui.end_row();

                    for (idx, hop) in st.hops[..visible].iter().enumerate() {
                        let loss = hop.loss_pct();
                        let spike_delta = st
                            .hop_latency_delta(idx)
                            .filter(|&d| d >= spike_threshold_ms);
                        let loss_diag = st.diagnose_hop_loss(idx);

                        let row_color = if hop.addr.is_none() {
                            Color32::GRAY
                        } else if spike_delta.is_some() {
                            Color32::from_rgb(245, 130, 95)
                        } else if matches!(loss_diag, crate::stats::LossDiagnosis::ActualLoss)
                            && loss >= 25.0
                        {
                            Color32::from_rgb(235, 85, 85)
                        } else if loss > 0.0 {
                            Color32::from_rgb(235, 180, 50)
                        } else {
                            ui.visuals().text_color()
                        };

                        ui.label(
                            RichText::new(format!("{:<2}.", hop.ttl))
                                .font(mono.clone())
                                .color(row_color),
                        );

                        if st.show_asn {
                            let asn_str = match hop.addr {
                                Some(ip) => asn.lookup(ip),
                                None => "---".to_string(),
                            };
                            ui.label(
                                RichText::new(asn_str)
                                    .font(mono.clone())
                                    .color(if hop.addr.is_some() {
                                        Color32::from_rgb(100, 180, 245)
                                    } else {
                                        Color32::GRAY
                                    }),
                            );
                        }

                        if show_geo_isp {
                            let geo_str = match hop.addr {
                                Some(ip) => asn.lookup_geo_isp(ip),
                                None => "-".to_string(),
                            };
                            ui.label(
                                RichText::new(geo_str)
                                    .font(FontId::proportional(12.0))
                                    .weak(),
                            );
                        }

                        let host_str = match hop.addr {
                            Some(ip) => dns.display_host_formatted(ip, st.resolve_dns, st.show_ips),
                            None => "(waiting for reply)".to_string(),
                        };
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(host_str).font(mono.clone()).color(row_color));
                            if let Some(delta) = spike_delta {
                                ui.label(
                                    RichText::new(format!("⚠ +{:.0}ms", delta))
                                        .small()
                                        .strong()
                                        .color(Color32::from_rgb(255, 110, 80)),
                                )
                                .on_hover_text(format!(
                                    "Lonjakan Latensi (Bottleneck): +{:.1} ms dibanding hop sebelumnya (threshold {:.0} ms).",
                                    delta, spike_threshold_ms
                                ));
                            }
                        });

                        if hop.addr.is_none() && hop.sent == 0 {
                            for _ in 0..13 {
                                ui.label(RichText::new("-").font(mono.clone()).color(Color32::GRAY));
                            }
                        } else {
                            let loss_col = match loss_diag {
                                crate::stats::LossDiagnosis::Clean => Color32::from_rgb(75, 195, 115),
                                crate::stats::LossDiagnosis::RateLimited => Color32::from_rgb(235, 185, 65),
                                crate::stats::LossDiagnosis::ActualLoss => Color32::from_rgb(235, 85, 85),
                            };
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("{:>5.1}%", loss))
                                        .font(mono.clone())
                                        .color(loss_col),
                                );
                                match loss_diag {
                                    crate::stats::LossDiagnosis::RateLimited => {
                                        ui.label(
                                            RichText::new("ℹRL")
                                                .small()
                                                .strong()
                                                .color(Color32::from_rgb(235, 185, 65)),
                                        )
                                        .on_hover_text(
                                            "Kemungkinan ICMP Rate Limiting:\nRouter ini membatasi balasan ping/ICMP, tetapi hop berikutnya dan tujuan akhir tetap lancar (loss rendah/0%). Bukan gangguan nyata.",
                                        );
                                    }
                                    crate::stats::LossDiagnosis::ActualLoss => {
                                        ui.label(
                                            RichText::new("⚠")
                                                .small()
                                                .strong()
                                                .color(Color32::from_rgb(235, 85, 85)),
                                        )
                                        .on_hover_text(
                                            "Actual Packet Loss:\nKehilangan paket berlanjut hingga hop tujuan — indikasi gangguan jaringan nyata.",
                                        );
                                    }
                                    crate::stats::LossDiagnosis::Clean => {}
                                }
                            });

                            ui.label(RichText::new(format!("{:>4}", hop.sent)).font(mono.clone()));
                            ui.label(RichText::new(format!("{:>4}", hop.received)).font(mono.clone()));
                            ui.label(RichText::new(fmt_ms(hop.last_ms)).font(mono.clone()));

                            let avg_col = latency_color(hop.avg_ms());
                            ui.label(
                                RichText::new(fmt_ms(hop.avg_ms()))
                                    .font(mono.clone())
                                    .color(avg_col),
                            );
                            ui.label(
                                RichText::new(fmt_ms(hop.ema_ms))
                                    .font(mono.clone())
                                    .color(latency_color(hop.ema_ms)),
                            );
                            ui.label(RichText::new(fmt_ms(hop.best_ms)).font(mono.clone()));
                            ui.label(RichText::new(fmt_ms(hop.worst_ms)).font(mono.clone()));
                            ui.label(RichText::new(fmt_ms(hop.stdev_ms())).font(mono.clone()));
                            ui.label(RichText::new(fmt_ms(hop.jitter_last_ms)).font(mono.clone()));
                            ui.label(RichText::new(fmt_ms(hop.jitter_avg_ms())).font(mono.clone()));
                            ui.label(RichText::new(fmt_ms(hop.jitter_max_ms)).font(mono.clone()));

                            // PingPlotter-style real-time mini Sparkline graph
                            draw_hop_sparkline(ui, hop, sparkline_theme, active_accent);
                        }

                        ui.end_row();
                    }
                });
        });
}

fn draw_hop_sparkline(
    ui: &mut egui::Ui,
    hop: &crate::stats::HopStats,
    theme: SparklineTheme,
    accent: Color32,
) {
    let width = ui.available_width().clamp(320.0, 760.0);
    let max_samples = ((width / 5.2).round() as usize).clamp(60, 120);
    let samples = hop.recent_samples(max_samples);
    let height = 20.0_f32;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, 4.0, ui.visuals().extreme_bg_color);

    if !samples.is_empty() {
        let max_v = samples
            .iter()
            .filter_map(|&x| x)
            .fold(20.0_f64, f64::max);
        let bar_slot = width / (max_samples as f32);
        let bar_w = (bar_slot - 1.2).max(2.0);
        let start_slot = max_samples.saturating_sub(samples.len());

        for (i, s) in samples.iter().enumerate() {
            let x = rect.left() + ((start_slot + i) as f32) * bar_slot + 0.6;
            match s {
                None => {
                    let r = egui::Rect::from_min_max(
                        egui::pos2(x, rect.top() + 1.5),
                        egui::pos2(x + bar_w, rect.bottom() - 1.5),
                    );
                    painter.rect_filled(r, 1.0, Color32::from_rgb(235, 75, 75));
                }
                Some(ms) => {
                    let frac = ((*ms / max_v).clamp(0.12, 1.0)) as f32;
                    let h = (height - 3.0) * frac;
                    let r = egui::Rect::from_min_max(
                        egui::pos2(x, rect.bottom() - 1.5 - h),
                        egui::pos2(x + bar_w, rect.bottom() - 1.5),
                    );
                    painter.rect_filled(r, 1.0, theme.bar_color(*ms, accent));
                }
            }
        }
    }

    if resp.hovered() {
        let uni = hop.sparkline_unicode(48);
        resp.on_hover_text(format!(
            "Sparkline ({} sampel): {}\nEMA: {:.1} ms | Jint: {:.1} | Javg: {:.1} | Jmax: {:.1}",
            samples.len(),
            uni,
            hop.ema_ms.unwrap_or(0.0),
            hop.jitter_last_ms.unwrap_or(0.0),
            hop.jitter_avg_ms().unwrap_or(0.0),
            hop.jitter_max_ms.unwrap_or(0.0)
        ));
    }
}

fn draw_bars_view(ui: &mut egui::Ui, st: &MtrState, dns: &DnsCache, asn: &AsnCache) {
    let visible = st.visible_hops();
    let max_avg = st.hops[..visible]
        .iter()
        .filter_map(|h| h.avg_ms())
        .fold(10.0_f64, f64::max);

    let mono = FontId::monospace(13.0);

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for hop in &st.hops[..visible] {
                ui.horizontal(|ui| {
                    let host = match hop.addr {
                        Some(ip) => {
                            let h = dns.display_host_formatted(ip, st.resolve_dns, st.show_ips);
                            if st.show_asn {
                                format!("{:<2}. {:<9} {}", hop.ttl, asn.lookup(ip), h)
                            } else {
                                format!("{:<2}. {}", hop.ttl, h)
                            }
                        }
                        None => format!("{:<2}. (waiting for reply)", hop.ttl),
                    };

                    ui.allocate_ui_with_layout(
                        Vec2::new(350.0, 20.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_width(350.0);
                            ui.set_max_width(350.0);
                            ui.add(
                                egui::Label::new(RichText::new(host).font(mono.clone())).truncate(),
                            );
                        },
                    );

                    let avg = hop.avg_ms().unwrap_or(0.0);
                    let frac = if hop.addr.is_some() {
                        (avg / max_avg).clamp(0.0, 1.0) as f32
                    } else {
                        0.0
                    };

                    let avail = (ui.available_width() - 175.0).max(80.0);
                    let (rect, _) = ui.allocate_exact_size(Vec2::new(avail, 18.0), egui::Sense::hover());
                    let painter = ui.painter();
                    painter.rect_filled(rect, 5.0, ui.visuals().extreme_bg_color);
                    if frac > 0.0 {
                        let mut bar = rect;
                        bar.set_width((rect.width() * frac).max(6.0));
                        painter.rect_filled(bar, 5.0, latency_color(hop.avg_ms()));
                    }

                    ui.label(
                        RichText::new(format!("{:>6.1} ms | {:>5.1}%", avg, hop.loss_pct()))
                            .font(mono.clone()),
                    );
                });
                ui.add_space(4.0);
            }
        });
}

fn draw_history_view(ui: &mut egui::Ui, st: &MtrState, dns: &DnsCache, asn: &AsnCache) {
    let visible = st.visible_hops();
    let mono = FontId::monospace(13.0);

    ui.label(
        RichText::new("Legenda:  .: <5ms   :: <20ms   >: <50ms   a: <100ms   b: <250ms   c: >=250ms   ?: hilang")
            .small()
            .monospace()
            .weak(),
    );
    ui.add_space(6.0);

    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for hop in &st.hops[..visible] {
                ui.horizontal(|ui| {
                    let host = match hop.addr {
                        Some(ip) => {
                            let h = dns.display_host_formatted(ip, st.resolve_dns, st.show_ips);
                            if st.show_asn {
                                format!("{:<2}. {:<9} {}", hop.ttl, asn.lookup(ip), h)
                            } else {
                                format!("{:<2}. {}", hop.ttl, h)
                            }
                        }
                        None => format!("{:<2}. (waiting for reply)", hop.ttl),
                    };

                    ui.allocate_ui_with_layout(
                        Vec2::new(330.0, 18.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_width(330.0);
                            ui.set_max_width(330.0);
                            ui.add(
                                egui::Label::new(RichText::new(host).font(mono.clone())).truncate(),
                            );
                        },
                    );

                    ui.spacing_mut().item_spacing.x = 1.0;
                    for item in &hop.history {
                        let (ch, col) = match item {
                            None => ("?", Color32::from_rgb(235, 85, 85)),
                            Some(ms) if *ms < 5.0 => (".", Color32::from_rgb(75, 200, 115)),
                            Some(ms) if *ms < 20.0 => (":", Color32::from_rgb(75, 200, 115)),
                            Some(ms) if *ms < 50.0 => (">", Color32::from_rgb(70, 195, 230)),
                            Some(ms) if *ms < 100.0 => ("a", Color32::from_rgb(235, 190, 55)),
                            Some(ms) if *ms < 250.0 => ("b", Color32::from_rgb(240, 140, 50)),
                            Some(_) => ("c", Color32::from_rgb(235, 85, 85)),
                        };
                        ui.label(RichText::new(ch).font(mono.clone()).color(col));
                    }
                });
            }
        });
}

fn fmt_ms(v: Option<f64>) -> String {
    match v {
        Some(ms) => format!("{:>6.1}", ms),
        None => format!("{:>6.1}", 0.0),
    }
}

fn latency_color(v: Option<f64>) -> Color32 {
    match v {
        None => Color32::GRAY,
        Some(ms) if ms < 30.0 => Color32::from_rgb(75, 200, 115),
        Some(ms) if ms < 100.0 => Color32::from_rgb(235, 190, 55),
        Some(_) => Color32::from_rgb(235, 85, 85),
    }
}

fn render_dig_panel(ui: &mut egui::Ui, dig_state: &DigTabState) {
    let snapshot = {
        let p = dig_state.phase.lock().unwrap();
        match &*p {
            DigPhase::Idle => (0u8, None, None, None),
            DigPhase::Querying(t) => (1u8, Some(t.clone()), None, None),
            DigPhase::Done(exec) => (2u8, None, Some(exec.clone()), None),
            DigPhase::Error(e) => (3u8, None, None, Some(e.clone())),
        }
    };

    match snapshot {
        (0, _, _, _) => {
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(60.0);
                    ui.heading("DNS Lookup (mtr-rs dig)");
                    ui.add_space(8.0);
                    ui.label("Masukkan domain atau IP di atas, pilih tipe record (A, AAAA, MX, NS, TXT, SOA, SRV, CAA, dll.), lalu klik 🔎 Query.");
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Pure Rust RFC 1035 / EDNS0 DNS client — mendukung UDP/TCP, +trace, +dnssec, dan Reverse DNS (-x).")
                            .small()
                            .weak(),
                    );
                });
            });
        }
        (1, Some(target), _, _) => {
            ui.centered_and_justified(|ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(format!("Mengirim DNS query untuk '{}'...", target));
                });
            });
        }
        (3, _, _, Some(err)) => {
            ui.add_space(20.0);
            egui::Frame::group(ui.style())
                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(210, 75, 75)))
                .inner_margin(12.0)
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("Gagal melakukan DNS query")
                            .strong()
                            .color(Color32::from_rgb(235, 95, 95)),
                    );
                    ui.add_space(4.0);
                    ui.label(err);
                });
        }
        (2, _, Some(exec), _) => {
            // Summary header bar
            if let Some(ref res) = exec.result {
                let msg = &res.message;
                let status_str = dig::rcode_name(msg.rcode);
                let status_col = if msg.rcode == 0 {
                    Color32::from_rgb(75, 200, 115)
                } else {
                    Color32::from_rgb(235, 95, 95)
                };

                egui::Frame::group(ui.style())
                    .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("STATUS:").strong().small());
                            ui.label(RichText::new(status_str).strong().small().color(status_col));
                            ui.separator();
                            ui.label(
                                RichText::new(format!(
                                    "Server: {}#{} ({})",
                                    res.server_ip, res.server_port, res.transport
                                ))
                                .small()
                                .monospace(),
                            );
                            ui.separator();
                            ui.label(
                                RichText::new(format!("Time: {} ms", res.query_time_ms))
                                    .small()
                                    .monospace(),
                            );
                            ui.separator();
                            ui.label(
                                RichText::new(format!("Size: {} B", msg.wire_size))
                                    .small()
                                    .monospace(),
                            );
                            ui.separator();
                            ui.label(
                                RichText::new(format!(
                                    "ANS: {}  AUTH: {}  ADD: {}",
                                    msg.answers.len(),
                                    msg.authorities.len(),
                                    msg.additionals.len()
                                ))
                                .small()
                                .monospace(),
                            );
                        });
                    });
                ui.add_space(6.0);
            }

            if dig_state.view_raw || exec.options.short || exec.options.yaml {
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let mut text = exec.formatted.clone();
                        ui.add(
                            egui::TextEdit::multiline(&mut text)
                                .font(FontId::monospace(12.5))
                                .desired_width(f32::INFINITY)
                                .interactive(true),
                        );
                    });
            } else if !exec.trace_steps.is_empty() {
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (idx, step) in exec.trace_steps.iter().enumerate() {
                            egui::Frame::group(ui.style())
                                .inner_margin(8.0)
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "Step {} — {} ({}) • {} ms • {} B",
                                                idx + 1,
                                                step.server_name,
                                                step.server_ip,
                                                step.query_time_ms,
                                                step.wire_size
                                            ))
                                            .strong()
                                            .color(Color32::from_rgb(110, 200, 240)),
                                        );
                                        ui.label(RichText::new(&step.note).small().weak());
                                    });
                                    ui.add_space(4.0);
                                    render_dig_records_table(
                                        ui,
                                        &format!("trace_step_{}", idx),
                                        &step.records,
                                    );
                                });
                            ui.add_space(6.0);
                        }
                    });
            } else if let Some(ref res) = exec.result {
                let msg = &res.message;
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if !msg.answers.is_empty() {
                            ui.label(
                                RichText::new(format!("ANSWER SECTION ({})", msg.answers.len()))
                                    .strong()
                                    .color(Color32::from_rgb(75, 200, 115)),
                            );
                            ui.add_space(3.0);
                            render_dig_records_table(ui, "dig_ans_tbl", &msg.answers);
                            ui.add_space(10.0);
                        } else {
                            ui.label(RichText::new("Tidak ada record pada ANSWER SECTION.").weak());
                            ui.add_space(8.0);
                        }

                        if !msg.authorities.is_empty() {
                            ui.label(
                                RichText::new(format!(
                                    "AUTHORITY SECTION ({})",
                                    msg.authorities.len()
                                ))
                                .strong()
                                .color(Color32::from_rgb(235, 190, 55)),
                            );
                            ui.add_space(3.0);
                            render_dig_records_table(ui, "dig_auth_tbl", &msg.authorities);
                            ui.add_space(10.0);
                        }

                        if !msg.additionals.is_empty() {
                            ui.label(
                                RichText::new(format!(
                                    "ADDITIONAL SECTION ({})",
                                    msg.additionals.len()
                                ))
                                .strong()
                                .color(Color32::from_rgb(110, 200, 240)),
                            );
                            ui.add_space(3.0);
                            render_dig_records_table(ui, "dig_add_tbl", &msg.additionals);
                        }
                    });
            }
        }
        _ => {}
    }
}

fn render_dig_records_table(ui: &mut egui::Ui, id: &str, records: &[dig::DnsRecord]) {
    let mono = FontId::monospace(12.5);
    egui::Grid::new(id)
        .striped(true)
        .spacing([12.0, 4.0])
        .min_col_width(48.0)
        .show(ui, |ui| {
            for h in ["NAME", "TTL", "CLASS", "TYPE", "RDATA"] {
                ui.label(RichText::new(h).strong().small().weak());
            }
            ui.end_row();

            for r in records {
                ui.label(RichText::new(&r.name).font(mono.clone()));
                ui.label(RichText::new(r.ttl.to_string()).font(mono.clone()).weak());
                ui.label(RichText::new(r.rclass.as_str()).font(mono.clone()).weak());
                ui.label(
                    RichText::new(r.rtype.as_str())
                        .font(mono.clone())
                        .strong()
                        .color(Color32::from_rgb(110, 200, 240)),
                );
                ui.label(RichText::new(&r.rdata).font(mono.clone()));
                ui.end_row();
            }
        });
}

fn render_nmap_panel(ui: &mut egui::Ui, nmap_state: &NmapTabState) {
    let snapshot = {
        let p = nmap_state.phase.lock().unwrap();
        match &*p {
            NmapPhase::Idle => (0u8, None, None, None),
            NmapPhase::Scanning(t) => (1u8, Some(t.clone()), None, None),
            NmapPhase::Done(rep) => (2u8, None, Some(rep.clone()), None),
            NmapPhase::Error(e) => (3u8, None, None, Some(e.clone())),
        }
    };

    match snapshot {
        (0, _, _, _) => {
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(60.0);
                    ui.heading("Port & Service Scanner (mtr-rs nmap)");
                    ui.add_space(8.0);
                    ui.label("Masukkan target (IP, hostname, CIDR /24, atau rentang 192.168.1.1-50), pilih port, lalu klik 🛡 Scan.");
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Pure Rust TCP Connect (-sT) + Banner Grabbing (-sV) + Host Discovery (-sn) tanpa memerlukan root/Admin.")
                            .small()
                            .weak(),
                    );
                });
            });
        }
        (1, Some(target), _, _) => {
            let done = nmap_state.progress_done.load(Ordering::Relaxed);
            let total = nmap_state.progress_total.load(Ordering::Relaxed).max(1);
            let frac = (done as f32 / total as f32).clamp(0.0, 1.0);
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(80.0);
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new(format!(
                                "Scanning '{}' ({} / {} — {:.0}%)...",
                                target,
                                done,
                                total,
                                frac * 100.0
                            ))
                            .strong(),
                        );
                    });
                    ui.add_space(8.0);
                    ui.add_sized(
                        [380.0, 18.0],
                        egui::ProgressBar::new(frac).show_percentage(),
                    );
                });
            });
        }
        (3, _, _, Some(err)) => {
            ui.add_space(20.0);
            egui::Frame::group(ui.style())
                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(210, 75, 75)))
                .inner_margin(12.0)
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("Gagal menjalankan scan nmap")
                            .strong()
                            .color(Color32::from_rgb(235, 95, 95)),
                    );
                    ui.add_space(4.0);
                    ui.label(err);
                });
        }
        (2, _, Some(rep), _) => {
            let up_hosts = rep.hosts.iter().filter(|h| h.is_up).count();
            let open_ports: usize = rep
                .hosts
                .iter()
                .flat_map(|h| h.ports.iter())
                .filter(|p| p.state == nmap::PortState::Open)
                .count();

            egui::Frame::group(ui.style())
                .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(if rep.cancelled { "STOPPED" } else { "DONE" })
                                .strong()
                                .small()
                                .color(if rep.cancelled {
                                    Color32::from_rgb(235, 190, 55)
                                } else {
                                    Color32::from_rgb(75, 200, 115)
                                }),
                        );
                        ui.separator();
                        ui.label(
                            RichText::new(format!(
                                "Hosts: {} ({} up)  •  Open Ports: {}  •  Waktu: {:.2}s",
                                rep.hosts.len(),
                                up_hosts,
                                open_ports,
                                rep.elapsed_secs
                            ))
                            .small()
                            .monospace(),
                        );
                    });
                });
            ui.add_space(6.0);

            if nmap_state.view_raw {
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let mut txt = rep.formatted.clone();
                        ui.add(
                            egui::TextEdit::multiline(&mut txt)
                                .font(FontId::monospace(12.5))
                                .desired_width(f32::INFINITY)
                                .interactive(true),
                        );
                    });
            } else {
                let mono = FontId::monospace(12.5);
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (idx, h) in rep.hosts.iter().enumerate() {
                            if nmap_state.ping_scan && !h.is_up {
                                continue;
                            }
                            egui::Frame::group(ui.style())
                                .inner_margin(8.0)
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let badge_col = if h.is_up {
                                            Color32::from_rgb(75, 200, 115)
                                        } else {
                                            Color32::from_rgb(235, 95, 95)
                                        };
                                        ui.label(
                                            RichText::new(if h.is_up { "● UP" } else { "○ DOWN" })
                                                .strong()
                                                .small()
                                                .color(badge_col),
                                        );
                                        let title = if h.input_target != h.ip.to_string() {
                                            format!("{} ({})", h.input_target, h.ip)
                                        } else {
                                            h.ip.to_string()
                                        };
                                        ui.label(RichText::new(title).strong().monospace());
                                        if let Some(ms) = h.latency_ms {
                                            ui.label(
                                                RichText::new(format!("({:.1} ms)", ms))
                                                    .small()
                                                    .weak()
                                                    .monospace(),
                                            );
                                        }
                                        if let Some(ref os) = h.os_guess {
                                            ui.label(
                                                RichText::new(format!("• OS: {}", os))
                                                    .small()
                                                    .color(Color32::from_rgb(235, 190, 55)),
                                            );
                                        }
                                        if h.closed_count > 0 || h.filtered_count > 0 {
                                            ui.label(
                                                RichText::new(format!(
                                                    "• hidden: {} closed, {} filtered",
                                                    h.closed_count, h.filtered_count
                                                ))
                                                .small()
                                                .weak(),
                                            );
                                        }
                                    });

                                    if !h.ports.is_empty() {
                                        ui.add_space(4.0);
                                        egui::Grid::new(format!("nmap_host_{}", idx))
                                            .striped(true)
                                            .spacing([14.0, 4.0])
                                            .min_col_width(54.0)
                                            .show(ui, |ui| {
                                                for hdr in ["PORT", "STATE", "REASON", "SERVICE", "LATENCY", "VERSION / BANNER"] {
                                                    ui.label(RichText::new(hdr).strong().small().weak());
                                                }
                                                ui.end_row();
                                                for p in &h.ports {
                                                    let st_col = match p.state {
                                                        nmap::PortState::Open => Color32::from_rgb(75, 200, 115),
                                                        nmap::PortState::Closed => Color32::from_rgb(235, 95, 95),
                                                        nmap::PortState::Filtered | nmap::PortState::OpenFiltered => Color32::from_rgb(235, 190, 55),
                                                    };
                                                    ui.label(RichText::new(format!("{}/{}", p.port, p.proto.as_str())).font(mono.clone()));
                                                    ui.label(RichText::new(p.state.as_str()).font(mono.clone()).strong().color(st_col));
                                                    ui.label(RichText::new(&p.reason).font(mono.clone()).weak());
                                                    ui.label(RichText::new(&p.service).font(mono.clone()).color(Color32::from_rgb(110, 200, 240)));
                                                    ui.label(RichText::new(format!("{:.1} ms", p.latency_ms)).font(mono.clone()).weak());
                                                    ui.label(RichText::new(&p.version).font(mono.clone()));
                                                    ui.end_row();
                                                }
                                            });
                                        for p in &h.ports {
                                            for note in &p.script_notes {
                                                ui.label(
                                                    RichText::new(format!("  [{}] {}", p.port, note))
                                                        .font(mono.clone())
                                                        .small()
                                                        .color(Color32::from_rgb(160, 210, 180)),
                                                );
                                            }
                                        }
                                    } else if !nmap_state.ping_scan && h.is_up {
                                        ui.label(RichText::new("Tidak ada port open yang ditemukan.").small().weak());
                                    }
                                });
                            ui.add_space(6.0);
                        }
                    });
            }
        }
        _ => {}
    }
}

fn render_tools_panel(ui: &mut egui::Ui, tools: &ToolsTabState, accent: Color32) {
    let mono = FontId::monospace(12.5);
    match tools.sub {
        ToolSubTab::Ssl => {
            let snap = tools.ssl_phase.lock().ok().map(|p| match &*p {
                SslPhase::Idle => (0u8, None, None, None),
                SslPhase::Loading(t) => (1u8, Some(t.clone()), None, None),
                SslPhase::Done(r) => (2u8, None, Some(r.clone()), None),
                SslPhase::Error(e) => (3u8, None, None, Some(e.clone())),
            });
            match snap.unwrap_or((0, None, None, None)) {
                (0, _, _, _) => {
                    ui.centered_and_justified(|ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(60.0);
                            ui.heading("🔒 SSL / TLS Analyzer");
                            ui.add_space(6.0);
                            ui.label("Masukkan domain dan port (default 443), lalu klik Analyze SSL.");
                            ui.label(RichText::new("Menganalisis versi TLS, cipher suite, ALPN, rantai sertifikat X.509, SAN, dan sisa masa berlaku.").small().weak());
                        });
                    });
                }
                (1, Some(t), _, _) => {
                    ui.centered_and_justified(|ui| {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(format!("Melakukan TLS handshake ke {}...", t));
                        });
                    });
                }
                (3, _, _, Some(err)) => {
                    ui.label(RichText::new(format!("Error: {}", err)).color(Color32::from_rgb(235, 95, 95)));
                }
                (2, _, Some(res), _) => {
                    egui::Frame::group(ui.style())
                        .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(&res.negotiated_version).strong().color(Color32::from_rgb(75, 200, 115)));
                                ui.separator();
                                ui.label(RichText::new(&res.cipher_suite).monospace().small().color(accent));
                                if let Some(ref alpn) = res.alpn {
                                    ui.separator();
                                    ui.label(RichText::new(format!("ALPN: {}", alpn)).small().monospace());
                                }
                                ui.separator();
                                ui.label(RichText::new(format!("{:.1} ms • {} ({})", res.handshake_ms, res.host, res.ip)).small().monospace().weak());
                            });
                        });
                    ui.add_space(8.0);
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        for (idx, c) in res.certs.iter().enumerate() {
                            egui::Frame::group(ui.style()).inner_margin(10.0).show(ui, |ui| {
                                let role = if idx == 0 { "Leaf Certificate" } else { "Intermediate / CA" };
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(format!("[{}] {}", idx + 1, role)).strong().color(accent));
                                    if let Some(days) = c.days_remaining {
                                        let (lbl, col) = if days < 0 {
                                            (format!("EXPIRED ({} hari lalu)", -days), Color32::from_rgb(235, 85, 85))
                                        } else if days <= 30 {
                                            (format!("EXPIRING ({} hari lagi)", days), Color32::from_rgb(235, 190, 55))
                                        } else {
                                            (format!("VALID ({} hari lagi)", days), Color32::from_rgb(75, 200, 115))
                                        };
                                        ui.label(RichText::new(lbl).strong().small().color(col));
                                    }
                                });
                                ui.add_space(4.0);
                                egui::Grid::new(format!("ssl_cert_{}", idx)).spacing([12.0, 3.0]).show(ui, |ui| {
                                    for (k, v) in [
                                        ("Subject", c.subject.as_str()),
                                        ("Issuer", c.issuer.as_str()),
                                        ("Valid From", c.not_before.as_str()),
                                        ("Valid Until", c.not_after.as_str()),
                                        ("Public Key", c.pubkey_alg.as_str()),
                                        ("Signature", c.sig_alg.as_str()),
                                        ("Serial", c.serial_hex.as_str()),
                                    ] {
                                        ui.label(RichText::new(k).small().weak());
                                        ui.label(RichText::new(v).font(mono.clone()));
                                        ui.end_row();
                                    }
                                    if !c.sans.is_empty() {
                                        ui.label(RichText::new(format!("SANs ({})", c.sans.len())).small().weak());
                                        ui.label(RichText::new(c.sans.join(", ")).font(mono.clone()));
                                        ui.end_row();
                                    }
                                });
                            });
                            ui.add_space(6.0);
                        }
                    });
                }
                _ => {}
            }
        }
        ToolSubTab::Routes => {
            egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
                for (iface, routes) in &tools.routes.by_interface {
                    if tools.route_iface_filter != "ALL" && tools.route_iface_filter != *iface {
                        continue;
                    }
                    egui::Frame::group(ui.style()).inner_margin(10.0).show(ui, |ui| {
                        ui.label(
                            RichText::new(format!("Interface: {}  ({} routes)", iface, routes.len()))
                                .strong()
                                .color(accent),
                        );
                        ui.add_space(4.0);
                        egui::Grid::new(format!("route_tbl_{}", iface))
                            .striped(true)
                            .spacing([14.0, 4.0])
                            .show(ui, |ui| {
                                for h in ["FAMILY", "DESTINATION", "GATEWAY", "NETMASK", "METRIC", "FLAGS"] {
                                    ui.label(RichText::new(h).strong().small().weak());
                                }
                                ui.end_row();
                                for r in routes {
                                    let fam_col = if r.family == "IPv4" {
                                        Color32::from_rgb(75, 200, 115)
                                    } else {
                                        Color32::from_rgb(110, 200, 240)
                                    };
                                    ui.label(RichText::new(r.family).font(mono.clone()).color(fam_col));
                                    ui.label(RichText::new(&r.destination).font(mono.clone()).strong());
                                    ui.label(RichText::new(&r.gateway).font(mono.clone()));
                                    ui.label(RichText::new(&r.netmask).font(mono.clone()).weak());
                                    ui.label(RichText::new(&r.metric).font(mono.clone()).weak());
                                    ui.label(RichText::new(&r.flags).font(mono.clone()).weak());
                                    ui.end_row();
                                }
                            });
                    });
                    ui.add_space(6.0);
                }
            });
        }
        ToolSubTab::Whois => {
            let snap = tools.whois_phase.lock().ok().map(|p| match &*p {
                WhoisPhase::Idle => (0u8, None, None, None),
                WhoisPhase::Loading(t) => (1u8, Some(t.clone()), None, None),
                WhoisPhase::Done(r) => (2u8, None, Some(r.clone()), None),
                WhoisPhase::Error(e) => (3u8, None, None, Some(e.clone())),
            });
            match snap.unwrap_or((0, None, None, None)) {
                (0, _, _, _) => {
                    ui.centered_and_justified(|ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(60.0);
                            ui.heading("📋 WHOIS Lookup");
                            ui.add_space(6.0);
                            ui.label("Masukkan domain, IPv4/IPv6, atau ASN di atas lalu klik WHOIS.");
                            ui.label(RichText::new("Otomatis mengikuti referral IANA → TLD/RIR → Registrar melalui TCP port 43.").small().weak());
                        });
                    });
                }
                (1, Some(t), _, _) => {
                    ui.centered_and_justified(|ui| {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(format!("Mengambil data WHOIS untuk '{}'...", t));
                        });
                    });
                }
                (3, _, _, Some(err)) => {
                    ui.label(RichText::new(format!("Error: {}", err)).color(Color32::from_rgb(235, 95, 95)));
                }
                (2, _, Some(res), _) => {
                    ui.label(
                        RichText::new(format!("Servers: {}", res.servers_queried.join("  →  ")))
                            .small()
                            .monospace()
                            .color(accent),
                    );
                    ui.add_space(6.0);
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        if !res.summary.is_empty() {
                            egui::Frame::group(ui.style()).inner_margin(10.0).show(ui, |ui| {
                                ui.label(RichText::new("Ringkasan").strong());
                                ui.add_space(4.0);
                                egui::Grid::new("whois_summary_tbl").striped(true).spacing([14.0, 3.0]).show(ui, |ui| {
                                    for (k, v) in &res.summary {
                                        ui.label(RichText::new(k).small().weak());
                                        ui.label(RichText::new(v).font(mono.clone()));
                                        ui.end_row();
                                    }
                                });
                            });
                            ui.add_space(8.0);
                        }
                        let mut raw = res.raw.clone();
                        ui.add(
                            egui::TextEdit::multiline(&mut raw)
                                .font(mono.clone())
                                .desired_width(f32::INFINITY)
                                .interactive(true),
                        );
                    });
                }
                _ => {}
            }
        }
        ToolSubTab::IpCalc => {
            match net_tools::calculate_ip_with_split(&tools.ipcalc_input, tools.ipcalc_split) {
                Ok(res) => {
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        egui::Frame::group(ui.style()).inner_margin(12.0).show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("{} Subnet Details — {}", res.family, res.input))
                                    .strong()
                                    .color(accent),
                            );
                            ui.add_space(6.0);
                            egui::Grid::new("ipcalc_main_tbl").striped(true).spacing([18.0, 5.0]).show(ui, |ui| {
                                for (k, v) in &res.rows {
                                    ui.label(RichText::new(k).strong().small().weak());
                                    ui.label(RichText::new(v).font(mono.clone()));
                                    ui.end_row();
                                }
                            });
                        });
                        if !res.subnets.is_empty() {
                            ui.add_space(8.0);
                            egui::Frame::group(ui.style()).inner_margin(12.0).show(ui, |ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "Sub-Subnet Split (/{} — {} subnets)",
                                        res.split_prefix.unwrap_or(res.prefix),
                                        res.subnets.len()
                                    ))
                                    .strong()
                                    .color(accent),
                                );
                                ui.add_space(4.0);
                                egui::Grid::new("ipcalc_sub_tbl").striped(true).spacing([16.0, 4.0]).show(ui, |ui| {
                                    let headers = if res.family == "IPv6" {
                                        ["#", "SUBNET CIDR", "ADDRESS RANGE", "END ADDRESS", "/64 BLOCKS"]
                                    } else {
                                        ["#", "SUBNET CIDR", "USABLE HOST RANGE", "BROADCAST", "CAPACITY"]
                                    };
                                    for h in headers {
                                        ui.label(RichText::new(h).strong().small().weak());
                                    }
                                    ui.end_row();
                                    for (i, (c, r, b, cap)) in res.subnets.iter().enumerate() {
                                        ui.label(RichText::new(format!("{:>3}.", i + 1)).font(mono.clone()).weak());
                                        ui.label(RichText::new(c).font(mono.clone()).color(accent));
                                        ui.label(RichText::new(r).font(mono.clone()));
                                        ui.label(RichText::new(b).font(mono.clone()).weak());
                                        ui.label(RichText::new(cap).font(mono.clone()).weak());
                                        ui.end_row();
                                    }
                                });
                            });
                        }
                    });
                }
                Err(e) => {
                    ui.label(RichText::new(e).color(Color32::from_rgb(235, 190, 55)));
                }
            }
        }
    }
}

fn main() -> eframe::Result<()> {
    // On GNOME Wayland, winit falls back to plain grey CSD (no OS titlebar theme).
    // Prefer XWayland (x11) when DISPLAY is present so GNOME renders native OS-themed
    // window decorations (Yaru/GTK titlebar, rounded buttons, shadows, and window icon).
    #[cfg(target_os = "linux")]
    {
        let desktop = std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .to_ascii_uppercase();
        if std::env::var_os("WINIT_UNIX_BACKEND").is_none()
            && std::env::var_os("DISPLAY").is_some()
            && desktop.contains("GNOME")
        {
            std::env::set_var("WINIT_UNIX_BACKEND", "x11");
        }
    }

    let initial_target = std::env::args().nth(1);

    let mut viewport = egui::ViewportBuilder::default()
        .with_app_id("mtr-rs-gui")
        .with_title(format!("mtr-rs GUI v{} — My Traceroute", VERSION))
        .with_inner_size([1060.0, 620.0])
        .with_min_inner_size([760.0, 420.0]);
    if let Some(app_icon) = icon::load_app_icon() {
        viewport = viewport.with_icon(app_icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "mtr-rs-gui",
        options,
        Box::new(move |_cc| Ok(Box::new(MtrGuiApp::new(initial_target)))),
    )
}
