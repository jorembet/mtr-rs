#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[allow(dead_code)]
mod asn;
#[allow(dead_code)]
mod probe;
#[allow(dead_code)]
mod stats;

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use chrono::Local;
use eframe::egui::{self, Color32, FontId, RichText, Stroke, Vec2};

use crate::asn::AsnCache;
use crate::probe::{detect_backend, run_probe_loop, BackendKind, ProbeConfig};
use crate::stats::{detect_local_ip, get_local_hostname, DnsCache, MtrState};

const VERSION: &str = env!("CARGO_PKG_VERSION");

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

struct MtrGuiApp {
    target_input: String,
    recent_targets: Vec<String>,
    ip_version: IpVersion,
    resolve_dns: bool,
    show_ips: bool,
    show_asn: bool,
    interval_secs: f64,
    max_ttl: u8,
    timeout_secs: f64,
    view_mode: ViewMode,
    dark_mode: bool,

    phase: Arc<Mutex<SessionPhase>>,
    dns: DnsCache,
    asn: AsnCache,
    stop_flag: Arc<AtomicBool>,
    notice: Option<(String, bool)>,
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

        let mut app = Self {
            target_input,
            recent_targets,
            ip_version: IpVersion::Auto,
            resolve_dns: true,
            show_ips: true,
            show_asn: true,
            interval_secs: 1.0,
            max_ttl: 30,
            timeout_secs: 1.0,
            view_mode: ViewMode::Table,
            dark_mode: true,
            phase: Arc::new(Mutex::new(SessionPhase::Idle)),
            dns: DnsCache::new(),
            asn: AsnCache::new(),
            stop_flag: Arc::new(AtomicBool::new(false)),
            notice: None,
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

        thread::spawn(move || {
            let target_ip = match resolve_target(&target, ip_version) {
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

            let backend = match detect_backend(target_ip, BackendKind::Auto) {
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

            let state = Arc::new(Mutex::new(MtrState::new(
                local_host,
                local_ip,
                target,
                target_ip,
                backend.name().to_string(),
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
                backend,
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
        if self.dark_mode {
            ctx.set_visuals(egui::Visuals::dark());
        } else {
            ctx.set_visuals(egui::Visuals::light());
        }

        let active = self.is_active();
        if active {
            ctx.request_repaint_after(Duration::from_millis(120));
        }

        // Top control panel
        egui::TopBottomPanel::top("top_panel")
            .frame(egui::Frame::side_top_panel(&ctx.style()).inner_margin(egui::Margin::same(10.0)))
            .show(ctx, |ui| {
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
                        let theme_lbl = if self.dark_mode { "☀ Light" } else { "🌙 Dark" };
                        if ui.button(theme_lbl).clicked() {
                            self.dark_mode = !self.dark_mode;
                        }

                        let has_data = self.current_state().is_some();
                        if ui
                            .add_enabled(has_data, egui::Button::new("📋 Copy CSV"))
                            .clicked()
                        {
                            if let Some(csv) = self.build_csv_report() {
                                ctx.copy_text(csv);
                                self.notice = Some(("Report CSV disalin ke clipboard.".into(), false));
                            }
                        }
                        if ui
                            .add_enabled(has_data, egui::Button::new("📋 Copy TXT"))
                            .clicked()
                        {
                            if let Some(txt) = self.build_text_report() {
                                ctx.copy_text(txt);
                                self.notice = Some(("Report TXT disalin ke clipboard.".into(), false));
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

                    ui.separator();

                    ui.label("Interval:");
                    ui.add(
                        egui::DragValue::new(&mut self.interval_secs)
                            .speed(0.1)
                            .range(0.2..=30.0)
                            .suffix("s")
                            .fixed_decimals(1),
                    );

                    ui.label("Max TTL:");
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
            });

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
                    ui.centered_and_justified(|ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(60.0);
                            ui.heading("My Traceroute (mtr-rs)");
                            ui.add_space(8.0);
                            ui.label("Masukkan hostname atau alamat IP di atas, lalu klik ▶ Start atau tekan Enter.");
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new("Menggunakan Windows Native ICMP API (iphlpapi.dll) tanpa memerlukan hak Administrator.")
                                    .small()
                                    .weak(),
                            );
                        });
                    });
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
                        ViewMode::Table => draw_table_view(ui, &st, &self.dns, &self.asn, self.dark_mode),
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
) {
    let visible = st.visible_hops();
    let mono = FontId::monospace(13.0);
    let header_bg = if dark_mode {
        Color32::from_rgb(38, 42, 52)
    } else {
        Color32::from_rgb(225, 230, 238)
    };

    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("mtr_hop_table")
                .num_columns(if st.show_asn { 12 } else { 11 })
                .striped(true)
                .spacing(Vec2::new(10.0, 5.0))
                .min_col_width(42.0)
                .show(ui, |ui| {
                    // Header row
                    let headers_with_asn = [
                        "#", "ASN", "Host / IP", "Loss%", "Snt", "Rcv", "Last", "Avg", "Best",
                        "Wrst", "StDev", "Jitter",
                    ];
                    let headers_no_asn = [
                        "#", "Host / IP", "Loss%", "Snt", "Rcv", "Last", "Avg", "Best", "Wrst",
                        "StDev", "Jitter",
                    ];
                    let headers: &[&str] = if st.show_asn {
                        &headers_with_asn
                    } else {
                        &headers_no_asn
                    };

                    for h in headers {
                        egui::Frame::none()
                            .fill(header_bg)
                            .inner_margin(egui::Margin::symmetric(4.0, 3.0))
                            .show(ui, |ui| {
                                ui.label(RichText::new(*h).font(mono.clone()).strong());
                            });
                    }
                    ui.end_row();

                    for hop in &st.hops[..visible] {
                        let loss = hop.loss_pct();
                        let row_color = if hop.addr.is_none() {
                            Color32::GRAY
                        } else if loss >= 50.0 && hop.sent > 0 {
                            Color32::from_rgb(235, 85, 85)
                        } else if loss > 0.0 {
                            Color32::from_rgb(235, 180, 50)
                        } else {
                            ui.visuals().text_color()
                        };

                        ui.label(
                            RichText::new(format!("{:>2}.", hop.ttl))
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

                        let host_str = match hop.addr {
                            Some(ip) => dns.display_host_formatted(ip, st.resolve_dns, st.show_ips),
                            None => "(waiting for reply)".to_string(),
                        };
                        ui.label(RichText::new(host_str).font(mono.clone()).color(row_color));

                        if hop.addr.is_none() && hop.sent == 0 {
                            for _ in 0..9 {
                                ui.label(RichText::new("-").font(mono.clone()).color(Color32::GRAY));
                            }
                        } else {
                            let loss_col = if loss >= 50.0 {
                                Color32::from_rgb(235, 85, 85)
                            } else if loss > 0.0 {
                                Color32::from_rgb(235, 180, 50)
                            } else {
                                Color32::from_rgb(75, 195, 115)
                            };
                            ui.label(
                                RichText::new(format!("{:>5.1}%", loss))
                                    .font(mono.clone())
                                    .color(loss_col),
                            );
                            ui.label(RichText::new(format!("{:>5}", hop.sent)).font(mono.clone()));
                            ui.label(RichText::new(format!("{:>5}", hop.received)).font(mono.clone()));
                            ui.label(RichText::new(fmt_ms(hop.last_ms)).font(mono.clone()));

                            let avg_col = latency_color(hop.avg_ms());
                            ui.label(
                                RichText::new(fmt_ms(hop.avg_ms()))
                                    .font(mono.clone())
                                    .color(avg_col),
                            );
                            ui.label(RichText::new(fmt_ms(hop.best_ms)).font(mono.clone()));
                            ui.label(RichText::new(fmt_ms(hop.worst_ms)).font(mono.clone()));
                            ui.label(RichText::new(fmt_ms(hop.stdev_ms())).font(mono.clone()));
                            ui.label(RichText::new(fmt_ms(hop.jitter_last_ms)).font(mono.clone()));
                        }

                        ui.end_row();
                    }
                });
        });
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
                                format!("{:>2}. {:<9} {}", hop.ttl, asn.lookup(ip), h)
                            } else {
                                format!("{:>2}. {}", hop.ttl, h)
                            }
                        }
                        None => format!("{:>2}. (waiting for reply)", hop.ttl),
                    };

                    ui.add_sized(
                        [340.0, 20.0],
                        egui::Label::new(RichText::new(host).font(mono.clone())).truncate(),
                    );

                    let avg = hop.avg_ms().unwrap_or(0.0);
                    let frac = if hop.addr.is_some() {
                        (avg / max_avg).clamp(0.0, 1.0) as f32
                    } else {
                        0.0
                    };

                    let avail = (ui.available_width() - 140.0).max(80.0);
                    let (rect, _) = ui.allocate_exact_size(Vec2::new(avail, 16.0), egui::Sense::hover());
                    let painter = ui.painter();
                    painter.rect_filled(rect, 3.0, ui.visuals().extreme_bg_color);
                    if frac > 0.0 {
                        let mut bar = rect;
                        bar.set_width((rect.width() * frac).max(3.0));
                        painter.rect_filled(bar, 3.0, latency_color(hop.avg_ms()));
                    }

                    ui.label(
                        RichText::new(format!("{:>6.1} ms | {:>5.1}%", avg, hop.loss_pct()))
                            .font(mono.clone()),
                    );
                });
                ui.add_space(2.0);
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
                                format!("{:>2}. {:<9} {}", hop.ttl, asn.lookup(ip), h)
                            } else {
                                format!("{:>2}. {}", hop.ttl, h)
                            }
                        }
                        None => format!("{:>2}. (waiting for reply)", hop.ttl),
                    };

                    ui.add_sized(
                        [320.0, 18.0],
                        egui::Label::new(RichText::new(host).font(mono.clone())).truncate(),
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

fn main() -> eframe::Result<()> {
    let initial_target = std::env::args().nth(1);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("mtr-rs GUI v{} — My Traceroute", VERSION))
            .with_inner_size([1060.0, 620.0])
            .with_min_inner_size([760.0, 420.0]),
        ..Default::default()
    };

    eframe::run_native(
        "mtr-rs GUI",
        options,
        Box::new(move |_cc| Ok(Box::new(MtrGuiApp::new(initial_target)))),
    )
}
