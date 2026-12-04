use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::stats::MtrState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    Auto,
    Raw,
    Dgram,
    Ping,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveBackend {
    WinIcmp,
    Ping,
}

impl ActiveBackend {
    pub fn name(self) -> &'static str {
        match self {
            ActiveBackend::WinIcmp => "windows-icmp",
            ActiveBackend::Ping => "windows-ping",
        }
    }
}

pub fn detect_backend(_target_ip: IpAddr, requested: BackendKind) -> Result<ActiveBackend, String> {
    match requested {
        BackendKind::Ping => Ok(ActiveBackend::Ping),
        BackendKind::Auto | BackendKind::Raw | BackendKind::Dgram => Ok(ActiveBackend::WinIcmp),
    }
}

pub struct ProbeConfig {
    pub target_ip: IpAddr,
    pub max_ttl: u8,
    pub timeout: Duration,
    pub interval: Duration,
    pub max_cycles: Option<u64>,
    pub backend: ActiveBackend,
}

pub fn run_probe_loop(
    config: ProbeConfig,
    state: Arc<Mutex<MtrState>>,
    stop_flag: Arc<AtomicBool>,
) {
    while !stop_flag.load(Ordering::Relaxed) {
        let (paused, effective_max_ttl, current_cycles) = {
            let st = state.lock().unwrap();
            let eff = st.target_ttl.unwrap_or(config.max_ttl).min(config.max_ttl);
            (st.paused, eff, st.cycles)
        };

        if let Some(limit) = config.max_cycles {
            if current_cycles >= limit {
                break;
            }
        }

        if paused {
            thread::sleep(Duration::from_millis(100));
            continue;
        }

        let cycle_start = Instant::now();

        match config.backend {
            ActiveBackend::WinIcmp => {
                run_win_icmp_cycle(
                    config.target_ip,
                    effective_max_ttl,
                    config.timeout,
                    &state,
                    &stop_flag,
                );
            }
            ActiveBackend::Ping => {
                run_win_ping_cycle(
                    config.target_ip,
                    effective_max_ttl,
                    config.timeout,
                    &state,
                    &stop_flag,
                );
            }
        }

        if let Ok(mut st) = state.lock() {
            st.cycles += 1;
        }

        if let Some(limit) = config.max_cycles {
            if current_cycles + 1 >= limit {
                break;
            }
        }

        while !stop_flag.load(Ordering::Relaxed) {
            let elapsed = cycle_start.elapsed();
            if elapsed >= config.interval {
                break;
            }
            let remaining = config.interval - elapsed;
            thread::sleep(remaining.min(Duration::from_millis(50)));
        }
    }
}

fn record_hop_reply(
    state: &Arc<Mutex<MtrState>>,
    ttl: u8,
    addr: IpAddr,
    rtt_ms: f64,
    reached_target: bool,
) {
    if let Ok(mut st) = state.lock() {
        let idx = (ttl as usize).saturating_sub(1);
        if idx < st.hops.len() {
            let is_dest = reached_target || addr == st.target_ip;
            st.hops[idx].record_reply(addr, rtt_ms, is_dest);
            if is_dest {
                st.target_ttl = Some(match st.target_ttl {
                    Some(prev) => prev.min(ttl),
                    None => ttl,
                });
            }
        }
    }
}

fn record_hop_timeout(state: &Arc<Mutex<MtrState>>, ttl: u8) {
    if let Ok(mut st) = state.lock() {
        let idx = (ttl as usize).saturating_sub(1);
        if idx < st.hops.len() {
            st.hops[idx].record_timeout();
        }
    }
}

// ============================================================================
// Windows Native ICMP API (iphlpapi.dll) — works WITHOUT Administrator rights!
// ============================================================================

const INVALID_HANDLE_VALUE: isize = -1;
const IP_SUCCESS: u32 = 0;
const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;
const IP_TTL_EXPIRED_REASSEM: u32 = 11014;
const AF_INET6: u16 = 23;

#[repr(C)]
struct IpOptionInformation {
    ttl: u8,
    tos: u8,
    flags: u8,
    options_size: u8,
    options_data: *mut u8,
}

#[repr(C)]
struct IcmpEchoReply {
    address: u32,
    status: u32,
    round_trip_time: u32,
    data_size: u16,
    reserved: u16,
    data: *mut u8,
    options: IpOptionInformation,
}

#[repr(C)]
struct SockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[repr(C)]
struct Ipv6AddressEx {
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u16; 8],
    sin6_scope_id: u32,
}

#[repr(C)]
struct Icmpv6EchoReply {
    address: Ipv6AddressEx,
    status: u32,
    round_trip_time: u32,
}

#[link(name = "iphlpapi")]
extern "system" {
    fn IcmpCreateFile() -> isize;
    fn Icmp6CreateFile() -> isize;
    fn IcmpCloseHandle(icmp_handle: isize) -> i32;
    fn IcmpSendEcho(
        icmp_handle: isize,
        destination_address: u32,
        request_data: *const u8,
        request_size: u16,
        request_options: *const IpOptionInformation,
        reply_buffer: *mut u8,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
    fn Icmp6SendEcho2(
        icmp_handle: isize,
        event: isize,
        apc_routine: *const u8,
        apc_context: *const u8,
        source_address: *const SockAddrIn6,
        destination_address: *const SockAddrIn6,
        request_data: *const u8,
        request_size: u16,
        request_options: *const IpOptionInformation,
        reply_buffer: *mut u8,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
}

fn run_win_icmp_cycle(
    target_ip: IpAddr,
    max_ttl: u8,
    timeout: Duration,
    state: &Arc<Mutex<MtrState>>,
    stop_flag: &Arc<AtomicBool>,
) {
    let timeout_ms = timeout.as_millis().clamp(200, 10_000) as u32;
    let mut handles = Vec::with_capacity(max_ttl as usize);

    for ttl in 1..=max_ttl {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        let state_cl = Arc::clone(state);
        let handle = thread::spawn(move || {
            let res = match target_ip {
                IpAddr::V4(v4) => probe_win_v4(v4, ttl, timeout_ms),
                IpAddr::V6(v6) => probe_win_v6(v6, ttl, timeout_ms),
            };
            if let Some((ip, rtt_ms, reached)) = res {
                record_hop_reply(&state_cl, ttl, ip, rtt_ms, reached);
            } else {
                let target_ttl = state_cl.lock().ok().and_then(|s| s.target_ttl);
                if target_ttl.map_or(true, |tt| ttl <= tt) {
                    record_hop_timeout(&state_cl, ttl);
                }
            }
        });
        handles.push(handle);
    }

    for h in handles {
        let _ = h.join();
    }
}

fn probe_win_v4(target: Ipv4Addr, ttl: u8, timeout_ms: u32) -> Option<(IpAddr, f64, bool)> {
    let handle = unsafe { IcmpCreateFile() };
    if handle == INVALID_HANDLE_VALUE || handle == 0 {
        return None;
    }

    let req_data = [0x41u8; 32];
    let opts = IpOptionInformation {
        ttl,
        tos: 0,
        flags: 0,
        options_size: 0,
        options_data: std::ptr::null_mut(),
    };
    let mut reply_buf = [0u8; 256];
    let dest_u32 = u32::from_ne_bytes(target.octets());

    let start = Instant::now();
    let count = unsafe {
        IcmpSendEcho(
            handle,
            dest_u32,
            req_data.as_ptr(),
            req_data.len() as u16,
            &opts,
            reply_buf.as_mut_ptr(),
            reply_buf.len() as u32,
            timeout_ms,
        )
    };
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    unsafe { IcmpCloseHandle(handle) };

    if count == 0 {
        return None;
    }

    let reply = unsafe { &*(reply_buf.as_ptr() as *const IcmpEchoReply) };
    let ip = IpAddr::V4(Ipv4Addr::from(reply.address.to_ne_bytes()));
    let rtt = if reply.round_trip_time > 0 {
        reply.round_trip_time as f64
    } else {
        elapsed_ms
    };

    match reply.status {
        IP_SUCCESS => Some((ip, rtt, true)),
        IP_TTL_EXPIRED_TRANSIT | IP_TTL_EXPIRED_REASSEM => Some((ip, rtt, ip == IpAddr::V4(target))),
        _ => None,
    }
}

fn probe_win_v6(target: Ipv6Addr, ttl: u8, timeout_ms: u32) -> Option<(IpAddr, f64, bool)> {
    let handle = unsafe { Icmp6CreateFile() };
    if handle == INVALID_HANDLE_VALUE || handle == 0 {
        return None;
    }

    let src = SockAddrIn6 {
        sin6_family: AF_INET6,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: [0u8; 16],
        sin6_scope_id: 0,
    };
    let dst = SockAddrIn6 {
        sin6_family: AF_INET6,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: target.octets(),
        sin6_scope_id: 0,
    };
    let req_data = [0x41u8; 32];
    let opts = IpOptionInformation {
        ttl,
        tos: 0,
        flags: 0,
        options_size: 0,
        options_data: std::ptr::null_mut(),
    };
    let mut reply_buf = [0u8; 256];

    let start = Instant::now();
    let count = unsafe {
        Icmp6SendEcho2(
            handle,
            0,
            std::ptr::null(),
            std::ptr::null(),
            &src,
            &dst,
            req_data.as_ptr(),
            req_data.len() as u16,
            &opts,
            reply_buf.as_mut_ptr(),
            reply_buf.len() as u32,
            timeout_ms,
        )
    };
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    unsafe { IcmpCloseHandle(handle) };

    if count == 0 {
        return None;
    }

    let reply = unsafe { &*(reply_buf.as_ptr() as *const Icmpv6EchoReply) };
    let mut octets = [0u8; 16];
    for (i, &word) in reply.address.sin6_addr.iter().enumerate() {
        let bytes = word.to_ne_bytes();
        octets[i * 2] = bytes[0];
        octets[i * 2 + 1] = bytes[1];
    }
    let ip = IpAddr::V6(Ipv6Addr::from(octets));
    let rtt = if reply.round_trip_time > 0 {
        reply.round_trip_time as f64
    } else {
        elapsed_ms
    };

    match reply.status {
        IP_SUCCESS => Some((ip, rtt, true)),
        IP_TTL_EXPIRED_TRANSIT | IP_TTL_EXPIRED_REASSEM => Some((ip, rtt, ip == IpAddr::V6(target))),
        _ => None,
    }
}

// ============================================================================
// Windows `ping.exe` Subprocess Fallback
// ============================================================================

fn run_win_ping_cycle(
    target_ip: IpAddr,
    max_ttl: u8,
    timeout: Duration,
    state: &Arc<Mutex<MtrState>>,
    stop_flag: &Arc<AtomicBool>,
) {
    let timeout_ms = timeout.as_millis().clamp(200, 10_000) as u32;
    let mut handles = Vec::with_capacity(max_ttl as usize);

    for ttl in 1..=max_ttl {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        let state_cl = Arc::clone(state);
        let handle = thread::spawn(move || {
            let start = Instant::now();
            let mut cmd = Command::new("ping");
            if target_ip.is_ipv6() {
                cmd.arg("-6");
            } else {
                cmd.arg("-4");
            }
            cmd.args([
                "-n",
                "1",
                "-i",
                &ttl.to_string(),
                "-w",
                &timeout_ms.to_string(),
                &target_ip.to_string(),
            ]);

            let output = match cmd.output() {
                Ok(o) => o,
                Err(_) => {
                    record_hop_timeout(&state_cl, ttl);
                    return;
                }
            };
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            let text = String::from_utf8_lossy(&output.stdout);

            if let Some((ip, rtt_ms, reached)) = parse_win_ping(&text, target_ip, elapsed_ms) {
                record_hop_reply(&state_cl, ttl, ip, rtt_ms, reached);
            } else {
                let target_ttl = state_cl.lock().ok().and_then(|s| s.target_ttl);
                if target_ttl.map_or(true, |tt| ttl <= tt) {
                    record_hop_timeout(&state_cl, ttl);
                }
            }
        });
        handles.push(handle);
    }

    for h in handles {
        let _ = h.join();
    }
}

fn parse_win_ping(text: &str, target_ip: IpAddr, fallback_ms: f64) -> Option<(IpAddr, f64, bool)> {
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("ttl expired") {
            let ip = extract_ip_from_reply(line)?;
            return Some((ip, fallback_ms, ip == target_ip));
        }
        if lower.contains("bytes=") && (lower.contains("time=") || lower.contains("time<")) {
            let ip = extract_ip_from_reply(line).unwrap_or(target_ip);
            let rtt = extract_win_time_ms(line).unwrap_or(fallback_ms);
            return Some((ip, rtt, true));
        }
    }
    None
}

fn extract_ip_from_reply(line: &str) -> Option<IpAddr> {
    for token in line.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| c == ':' || c == '[' || c == ']' || c == ',');
        if let Ok(ip) = cleaned.parse::<IpAddr>() {
            return Some(ip);
        }
    }
    None
}

fn extract_win_time_ms(line: &str) -> Option<f64> {
    let lower = line.to_ascii_lowercase();
    if let Some(idx) = lower.find("time=") {
        let rest = &lower[idx + 5..];
        let num = rest.split("ms").next()?.trim();
        return num.parse::<f64>().ok();
    }
    if lower.contains("time<1ms") {
        return Some(0.5);
    }
    None
}
