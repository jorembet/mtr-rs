mod asn;
#[allow(dead_code)]
mod dig;
#[allow(dead_code)]
mod net_tools;
#[allow(dead_code)]
mod nmap;
mod probe;
#[allow(dead_code)]
mod report_doctor;
mod stats;
mod ui;

use std::io::{self, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use clap::{Parser, ValueEnum};
#[cfg(windows)]
use clap::Parser;

use crate::asn::AsnCache;
use crate::probe::{
    detect_backend, parse_target_host_port, run_probe_loop, BackendKind, ProbeConfig,
};
use crate::stats::{detect_local_ip, get_local_hostname, DnsCache, MtrState};

#[cfg(unix)]
#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliBackend {
    Auto,
    Raw,
    Dgram,
    Ping,
    Tcp,
}

#[cfg(unix)]
impl From<CliBackend> for BackendKind {
    fn from(b: CliBackend) -> Self {
        match b {
            CliBackend::Auto => BackendKind::Auto,
            CliBackend::Raw => BackendKind::Raw,
            CliBackend::Dgram => BackendKind::Dgram,
            CliBackend::Ping => BackendKind::Ping,
            CliBackend::Tcp => BackendKind::Tcp,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "mtr-rs",
    version,
    about = "My traceroute (MTR) in Rust — interactive network diagnostic tool"
)]
struct Args {
    /// Target hostname or IPv4/IPv6 address (prompts interactively if omitted)
    target: Option<String>,

    /// Use IPv4 only
    #[arg(short = '4', conflicts_with = "ipv6")]
    ipv4: bool,

    /// Use IPv6 only
    #[arg(short = '6', conflicts_with = "ipv4")]
    ipv6: bool,

    /// Do not resolve hostnames (numeric IP output)
    #[arg(short = 'n', long = "no-dns")]
    no_dns: bool,

    /// Show both hostname and IP address
    #[arg(short = 'b', long = "show-ips")]
    show_ips: bool,

    /// Display Autonomous System (AS) number for each hop
    #[arg(short = 'z', long = "aslookup")]
    aslookup: bool,

    /// Report mode (non-interactive summary)
    #[arg(short = 'r', long = "report")]
    report: bool,

    /// Wide report mode (do not truncate hostnames)
    #[arg(short = 'w', long = "report-wide")]
    report_wide: bool,

    /// Number of probe cycles in report mode
    #[arg(short = 'c', long = "report-cycles", default_value_t = 10)]
    report_cycles: u64,

    /// Interval between probe cycles in seconds
    #[arg(short = 'i', long = "interval", default_value_t = 1.0)]
    interval: f64,

    /// Maximum TTL / number of hops
    #[arg(short = 'm', long = "max-ttl", default_value_t = 30)]
    max_ttl: u8,

    /// Timeout per probe in seconds
    #[arg(short = 't', long = "timeout", default_value_t = 1.0)]
    timeout: f64,

    /// Packet size in bytes for MTU/Jumbo testing (28..=9000, default: 64)
    #[arg(short = 's', long = "psize", default_value_t = 64)]
    packet_size: usize,

    /// Number of rapid burst probes per cycle (1..=10, default: 1)
    #[arg(long = "burst", default_value_t = 1)]
    burst_count: u8,

    /// Output report as JSON (implies --report)
    #[arg(long = "json")]
    json: bool,

    /// Report output format: text, json, html, csv (implies --report if set)
    #[arg(long = "report-format")]
    report_format: Option<String>,

    /// Save report output to file (auto-detects .json/.html/.csv/.txt)
    #[arg(short = 'o', long = "output")]
    output: Option<String>,

    /// Record live probe session to a JSONL file for later offline replay
    #[arg(long = "mtr-record")]
    mtr_record: Option<String>,

    /// Replay a recorded MTR JSONL session offline (no packets sent)
    #[arg(long = "mtr-replay")]
    mtr_replay: Option<String>,

    /// Run non-invasive environment self-check (DNS, source IP, route, backend) without probing
    #[arg(long = "doctor")]
    doctor: bool,

    /// Use TCP SYN/Connect probing instead of ICMP (also auto-enabled for host:port targets)
    #[arg(short = 'T', long = "tcp")]
    tcp: bool,

    /// Target TCP port for TCP probing (implies --tcp; default 80 when --tcp is set)
    #[arg(short = 'P', long = "port")]
    port: Option<u16>,

    /// Probe backend (auto tries raw -> dgram -> ping; tcp for TCP probing)
    #[cfg(unix)]
    #[arg(long = "backend", value_enum, default_value_t = CliBackend::Auto)]
    backend: CliBackend,
}

fn resolve_target(target: &str, force_v4: bool, force_v6: bool) -> Result<IpAddr, String> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        if force_v4 && !ip.is_ipv4() {
            return Err(format!("Target '{}' is IPv6, but -4 was specified", target));
        }
        if force_v6 && !ip.is_ipv6() {
            return Err(format!("Target '{}' is IPv4, but -6 was specified", target));
        }
        return Ok(ip);
    }

    let addrs: Vec<IpAddr> = (target, 0)
        .to_socket_addrs()
        .map_err(|e| format!("Failed to resolve '{}': {}", target, e))?
        .map(|sa| sa.ip())
        .collect();

    if force_v4 {
        addrs
            .into_iter()
            .find(|ip| ip.is_ipv4())
            .ok_or_else(|| format!("No IPv4 address found for '{}'", target))
    } else if force_v6 {
        addrs
            .into_iter()
            .find(|ip| ip.is_ipv6())
            .ok_or_else(|| format!("No IPv6 address found for '{}'", target))
    } else {
        addrs
            .into_iter()
            .next()
            .ok_or_else(|| format!("No address found for '{}'", target))
    }
}

fn prompt_interactive_args() -> Args {
    println!("mtr-rs v{} — My Traceroute (Windows / Cross-Platform)", env!("CARGO_PKG_VERSION"));
    println!("Masukkan host/IP target (opsional: sertakan flag seperti -z -b -4 -6 -r).");
    println!("Kosongkan lalu tekan Enter untuk keluar.\n");

    loop {
        print!("Target> ");
        let _ = io::stdout().flush();

        let mut line = String::new();
        match io::stdin().read_line(&mut line) {
            Ok(0) => process::exit(0),
            Ok(_) => {}
            Err(e) => {
                eprintln!("mtr-rs: failed to read input: {}", e);
                process::exit(1);
            }
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            process::exit(0);
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        match Args::try_parse_from(std::iter::once("mtr-rs").chain(tokens)) {
            Ok(parsed) if parsed.target.is_some() => return parsed,
            Ok(_) => {
                eprintln!("Target belum diisi. Contoh: 1.1.1.1 atau -z -b google.com\n");
            }
            Err(err) => {
                eprintln!("{}\n", err);
            }
        }
    }
}

fn wait_for_enter() {
    print!("\nTekan Enter untuk keluar...");
    let _ = io::stdout().flush();
    let mut buf = String::new();
    let _ = io::stdin().read_line(&mut buf);
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    if let Some(sub) = raw_args.get(1).map(|s| s.to_ascii_lowercase()) {
        match sub.as_str() {
            "dig" => process::exit(dig::run_dig_cli(&raw_args[2..])),
            "nmap" => process::exit(nmap::run_nmap_cli(&raw_args[2..])),
            "ssl" | "tls" => process::exit(net_tools::run_ssl_cli(&raw_args[2..])),
            "route" | "routes" => process::exit(net_tools::run_route_cli()),
            "whois" => process::exit(net_tools::run_whois_cli(&raw_args[2..])),
            "ipcalc" | "subnet" => process::exit(net_tools::run_ipcalc_cli(&raw_args[2..])),
            "tcp" => process::exit(net_tools::run_tcp_cli(&raw_args[2..], false)),
            "tcp6" => process::exit(net_tools::run_tcp_cli(&raw_args[2..], true)),
            _ => {}
        }
    }

    let mut args = Args::parse();

    if args.doctor {
        print!("{}", report_doctor::run_doctor_report(args.target.as_deref()));
        return;
    }

    // Offline Replay Mode (--mtr-replay <file>)
    if let Some(ref replay_path) = args.mtr_replay {
        let replayed = match report_doctor::load_replay_state(
            std::path::Path::new(replay_path),
            !args.no_dns,
            args.show_ips,
            args.aslookup,
        ) {
            Ok(st) => st,
            Err(e) => {
                eprintln!("mtr-rs replay: {}", e);
                process::exit(1);
            }
        };
        let state = Arc::new(Mutex::new(replayed));
        let dns = DnsCache::new();
        let asn = AsnCache::new();
        let stop_flag = Arc::new(AtomicBool::new(true));
        let report_mode = args.report || args.report_wide || args.json || args.report_format.is_some() || args.output.is_some();

        if report_mode {
            if let Ok(st) = state.lock() {
                emit_formatted_report(&args, &st, &dns, &asn);
            }
        } else if let Err(err) = ui::run_tui(Arc::clone(&state), dns, asn, stop_flag) {
            eprintln!("mtr-rs replay TUI error: {}", err);
            process::exit(1);
        }
        return;
    }

    let launched_interactively = args.target.is_none();
    if launched_interactively {
        args = prompt_interactive_args();
    }
    let raw_target = args.target.clone().unwrap_or_default();
    let (target_host, parsed_port) = parse_target_host_port(&raw_target);
    let tcp_port = args
        .port
        .or(parsed_port)
        .or_else(|| if args.tcp { Some(80) } else { None });
    let target = if let Some(p) = tcp_port {
        if raw_target.contains(':') && parsed_port.is_some() {
            raw_target
        } else {
            format!("{}:{}", target_host, p)
        }
    } else {
        target_host.clone()
    };

    let target_ip = match resolve_target(&target_host, args.ipv4, args.ipv6) {
        Ok(ip) => ip,
        Err(err) => {
            eprintln!("mtr-rs: {}", err);
            if launched_interactively {
                wait_for_enter();
            }
            process::exit(1);
        }
    };

    #[cfg(unix)]
    let requested_backend: BackendKind = if tcp_port.is_some() {
        BackendKind::Tcp
    } else {
        args.backend.into()
    };
    #[cfg(windows)]
    let requested_backend: BackendKind = if tcp_port.is_some() {
        BackendKind::Tcp
    } else {
        BackendKind::Auto
    };

    let backend = match detect_backend(target_ip, requested_backend) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("mtr-rs: {}", err);
            if launched_interactively {
                wait_for_enter();
            }
            process::exit(1);
        }
    };

    let max_ttl = args.max_ttl.clamp(1, 64);
    let interval = Duration::from_secs_f64(args.interval.clamp(0.1, 60.0));
    let timeout = Duration::from_secs_f64(args.timeout.clamp(0.2, 10.0));
    let report_mode = args.report
        || args.report_wide
        || args.json
        || args.report_format.is_some()
        || args.output.is_some();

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
        !args.no_dns,
        args.show_ips,
        args.aslookup,
    )));

    let dns = DnsCache::new();
    let asn = AsnCache::new();
    let stop_flag = Arc::new(AtomicBool::new(false));

    let probe_cfg = ProbeConfig {
        target_ip,
        max_ttl,
        timeout,
        interval,
        max_cycles: if report_mode {
            Some(args.report_cycles.max(1))
        } else {
            None
        },
        packet_size: args.packet_size.clamp(28, 9000),
        burst_count: args.burst_count.clamp(1, 10),
        backend,
        tcp_port,
    };

    let rec_handle = if let Some(ref rec_path) = args.mtr_record {
        match report_doctor::spawn_recorder_thread(
            Arc::clone(&state),
            Arc::clone(&stop_flag),
            std::path::PathBuf::from(rec_path),
        ) {
            Ok(h) => Some(h),
            Err(e) => {
                eprintln!("mtr-rs: {}", e);
                process::exit(1);
            }
        }
    } else {
        None
    };

    if report_mode {
        run_probe_loop(probe_cfg, Arc::clone(&state), Arc::clone(&stop_flag));
        stop_flag.store(true, Ordering::Relaxed);
        if let Some(h) = rec_handle {
            let _ = h.join();
        }

        // Trigger async reverse DNS & ASN lookups for all discovered hops
        if !args.no_dns || args.aslookup {
            if let Ok(st) = state.lock() {
                let visible = st.visible_hops();
                for hop in &st.hops[..visible] {
                    if let Some(ip) = hop.addr {
                        if !args.no_dns {
                            let _ = dns.display_host(ip, true);
                        }
                        if args.aslookup {
                            let _ = asn.lookup(ip);
                        }
                    }
                }
            }
            let wait_deadline = Instant::now() + Duration::from_millis(3000);
            while Instant::now() < wait_deadline {
                let dns_pending = !args.no_dns && dns.has_pending();
                let asn_pending = args.aslookup && asn.has_pending();
                if !dns_pending && !asn_pending {
                    break;
                }
                thread::sleep(Duration::from_millis(40));
            }
        }

        if let Ok(st) = state.lock() {
            emit_formatted_report(&args, &st, &dns, &asn);
        }
        if launched_interactively {
            wait_for_enter();
        }
    } else {
        let probe_state = Arc::clone(&state);
        let probe_stop = Arc::clone(&stop_flag);
        let probe_handle = thread::spawn(move || {
            run_probe_loop(probe_cfg, probe_state, probe_stop);
        });

        let tui_res = ui::run_tui(Arc::clone(&state), dns, asn, Arc::clone(&stop_flag));
        stop_flag.store(true, Ordering::Relaxed);
        let _ = probe_handle.join();
        if let Some(h) = rec_handle {
            let _ = h.join();
        }

        if let Err(err) = tui_res {
            eprintln!("mtr-rs: terminal error: {}", err);
            if launched_interactively {
                wait_for_enter();
            }
            process::exit(1);
        }
    }
}

fn emit_formatted_report(args: &Args, st: &MtrState, dns: &DnsCache, asn: &AsnCache) {
    let fmt = if args.json {
        "json".to_string()
    } else if let Some(ref f) = args.report_format {
        f.trim().to_ascii_lowercase()
    } else if let Some(ref out_path) = args.output {
        let lower = out_path.to_ascii_lowercase();
        if lower.ends_with(".json") {
            "json".into()
        } else if lower.ends_with(".html") || lower.ends_with(".htm") {
            "html".into()
        } else if lower.ends_with(".csv") {
            "csv".into()
        } else {
            "text".into()
        }
    } else {
        "text".into()
    };

    let content = match fmt.as_str() {
        "json" => report_doctor::build_json_report(st, dns, asn),
        "html" | "htm" => report_doctor::build_html_report(st, dns, asn),
        "csv" => report_doctor::build_csv_report(st, dns, asn),
        _ => report_doctor::build_text_report(st, dns, asn, args.report_wide),
    };

    if let Some(ref out_path) = args.output {
        match std::fs::write(out_path, &content) {
            Ok(_) => println!("Report ({}) disimpan ke: {}", fmt, out_path),
            Err(e) => eprintln!("mtr-rs: gagal menulis '{}': {}", out_path, e),
        }
    } else {
        print!("{}", content);
    }
}
