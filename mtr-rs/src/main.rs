mod asn;
mod probe;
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
use crate::probe::{detect_backend, run_probe_loop, BackendKind, ProbeConfig};
use crate::stats::{detect_local_ip, get_local_hostname, DnsCache, MtrState};

#[cfg(unix)]
#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliBackend {
    Auto,
    Raw,
    Dgram,
    Ping,
}

#[cfg(unix)]
impl From<CliBackend> for BackendKind {
    fn from(b: CliBackend) -> Self {
        match b {
            CliBackend::Auto => BackendKind::Auto,
            CliBackend::Raw => BackendKind::Raw,
            CliBackend::Dgram => BackendKind::Dgram,
            CliBackend::Ping => BackendKind::Ping,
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

    /// Probe backend (auto tries raw -> dgram -> ping)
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
    let mut args = Args::parse();
    let launched_interactively = args.target.is_none();
    if launched_interactively {
        args = prompt_interactive_args();
    }
    let target = args.target.clone().unwrap_or_default();

    let target_ip = match resolve_target(&target, args.ipv4, args.ipv6) {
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
    let requested_backend: BackendKind = args.backend.into();
    #[cfg(windows)]
    let requested_backend: BackendKind = BackendKind::Auto;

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
    let report_mode = args.report || args.report_wide;

    let local_host = get_local_hostname();
    let local_ip = detect_local_ip(target_ip);

    let state = Arc::new(Mutex::new(MtrState::new(
        local_host,
        local_ip,
        target,
        target_ip,
        backend.name().to_string(),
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
        backend,
    };

    if report_mode {
        run_probe_loop(probe_cfg, Arc::clone(&state), Arc::clone(&stop_flag));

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
            ui::print_report(&st, &dns, &asn, args.report_wide);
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

        if let Err(err) = tui_res {
            eprintln!("mtr-rs: terminal error: {}", err);
            if launched_interactively {
                wait_for_enter();
            }
            process::exit(1);
        }
    }
}
