use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::io::RawFd;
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
    Tcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveBackend {
    Raw,
    Dgram,
    Ping,
    Tcp,
}

impl ActiveBackend {
    pub fn name(self) -> &'static str {
        match self {
            ActiveBackend::Raw => "raw-icmp",
            ActiveBackend::Dgram => "dgram-icmp",
            ActiveBackend::Ping => "ping-fallback",
            ActiveBackend::Tcp => "tcp-syn",
        }
    }
}

pub fn detect_backend(target_ip: IpAddr, requested: BackendKind) -> Result<ActiveBackend, String> {
    match requested {
        BackendKind::Tcp => {
            if can_open_tcp(target_ip) {
                Ok(ActiveBackend::Tcp)
            } else {
                Err("Cannot open TCP socket for TCP probing on this system".to_string())
            }
        }
        BackendKind::Raw => {
            if can_open_raw(target_ip) {
                Ok(ActiveBackend::Raw)
            } else {
                Err("Cannot open raw ICMP socket (requires root or CAP_NET_RAW)".to_string())
            }
        }
        BackendKind::Dgram => {
            if can_open_dgram(target_ip) {
                Ok(ActiveBackend::Dgram)
            } else {
                Err("Cannot open unprivileged DGRAM ICMP socket on this system".to_string())
            }
        }
        BackendKind::Ping => {
            if can_run_ping() {
                Ok(ActiveBackend::Ping)
            } else {
                Err("Cannot find 'ping' binary in PATH".to_string())
            }
        }
        BackendKind::Auto => {
            if can_open_raw(target_ip) {
                Ok(ActiveBackend::Raw)
            } else if can_open_dgram(target_ip) {
                Ok(ActiveBackend::Dgram)
            } else if can_run_ping() {
                Ok(ActiveBackend::Ping)
            } else {
                Err("No usable probing backend available (raw, dgram, and ping all failed)".to_string())
            }
        }
    }
}

fn can_open_raw(target_ip: IpAddr) -> bool {
    let (domain, proto) = match target_ip {
        IpAddr::V4(_) => (libc::AF_INET, libc::IPPROTO_ICMP),
        IpAddr::V6(_) => (libc::AF_INET6, libc::IPPROTO_ICMPV6),
    };
    let fd = unsafe { libc::socket(domain, libc::SOCK_RAW, proto) };
    if fd >= 0 {
        unsafe { libc::close(fd) };
        true
    } else {
        false
    }
}

fn can_open_dgram(target_ip: IpAddr) -> bool {
    let (domain, proto, level, opt) = match target_ip {
        IpAddr::V4(_) => (libc::AF_INET, libc::IPPROTO_ICMP, libc::SOL_IP, libc::IP_RECVERR),
        IpAddr::V6(_) => (
            libc::AF_INET6,
            libc::IPPROTO_ICMPV6,
            libc::SOL_IPV6,
            libc::IPV6_RECVERR,
        ),
    };
    let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, proto) };
    if fd < 0 {
        return false;
    }
    let val: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &val as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    unsafe { libc::close(fd) };
    rc == 0
}

fn can_open_tcp(target_ip: IpAddr) -> bool {
    let domain = match target_ip {
        IpAddr::V4(_) => libc::AF_INET,
        IpAddr::V6(_) => libc::AF_INET6,
    };
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, libc::IPPROTO_TCP) };
    if fd >= 0 {
        unsafe { libc::close(fd) };
        true
    } else {
        false
    }
}

fn can_run_ping() -> bool {
    Command::new("ping")
        .arg("-V")
        .output()
        .is_ok()
        || Command::new("ping").arg("-h").output().is_ok()
}

pub struct ProbeConfig {
    pub target_ip: IpAddr,
    pub max_ttl: u8,
    pub timeout: Duration,
    pub interval: Duration,
    pub max_cycles: Option<u64>,
    pub packet_size: usize,
    pub burst_count: u8,
    pub backend: ActiveBackend,
    pub tcp_port: Option<u16>,
}

pub fn run_probe_loop(
    config: ProbeConfig,
    state: Arc<Mutex<MtrState>>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut seq_counter: u16 = 1;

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
        let pkt_size = config.packet_size.clamp(28, 9000);
        let bursts = config.burst_count.clamp(1, 10);

        for _b in 0..bursts {
            if stop_flag.load(Ordering::Relaxed) {
                break;
            }
            match config.backend {
                ActiveBackend::Raw => {
                    run_raw_cycle(
                        config.target_ip,
                        effective_max_ttl,
                        config.timeout,
                        pkt_size,
                        &mut seq_counter,
                        &state,
                        &stop_flag,
                    );
                }
                ActiveBackend::Dgram => {
                    run_dgram_cycle(
                        config.target_ip,
                        effective_max_ttl,
                        config.timeout,
                        pkt_size,
                        &mut seq_counter,
                        &state,
                        &stop_flag,
                    );
                }
                ActiveBackend::Ping => {
                    run_ping_cycle(
                        config.target_ip,
                        effective_max_ttl,
                        config.timeout,
                        pkt_size,
                        &state,
                        &stop_flag,
                    );
                }
                ActiveBackend::Tcp => {
                    let port = config.tcp_port.unwrap_or(80);
                    run_tcp_cycle(
                        config.target_ip,
                        port,
                        effective_max_ttl,
                        config.timeout,
                        &state,
                        &stop_flag,
                    );
                }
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

        // Wait remaining interval while staying responsive to stop_flag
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
// ICMP Packet Helpers
// ============================================================================

fn build_icmp_echo(is_v6: bool, ident: u16, seq: u16, packet_size: usize) -> Vec<u8> {
    let icmp_len = packet_size.saturating_sub(20).clamp(16, 8980);
    let mut pkt = vec![0u8; icmp_len];
    pkt[0] = if is_v6 { 128 } else { 8 }; // ICMPv6 Echo Request (128) or ICMPv4 Echo Request (8)
    pkt[1] = 0; // code
    pkt[2] = 0; // checksum hi
    pkt[3] = 0; // checksum lo
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    // Fill payload with recognizable pattern
    for (i, b) in pkt[8..].iter_mut().enumerate() {
        *b = (i as u8).wrapping_add(0x41);
    }
    if !is_v6 {
        let csum = internet_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    }
    pkt
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn set_ttl(fd: RawFd, is_v6: bool, ttl: u8) -> io::Result<()> {
    let val = ttl as libc::c_int;
    let (level, opt) = if is_v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
    } else {
        (libc::IPPROTO_IP, libc::IP_TTL)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &val as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn send_to_ip(fd: RawFd, target: IpAddr, data: &[u8]) -> io::Result<usize> {
    let rc = unsafe {
        match target {
            IpAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
                libc::sendto(
                    fd,
                    data.as_ptr() as *const libc::c_void,
                    data.len(),
                    0,
                    &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
            IpAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_addr.s6_addr = v6.octets();
                libc::sendto(
                    fd,
                    data.as_ptr() as *const libc::c_void,
                    data.len(),
                    0,
                    &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc >= 0 {
        Ok(rc as usize)
    } else {
        Err(io::Error::last_os_error())
    }
}

unsafe fn sockaddr_storage_to_ip(ss: &libc::sockaddr_storage) -> Option<IpAddr> {
    match ss.ss_family as libc::c_int {
        libc::AF_INET => {
            let sa = &*(ss as *const libc::sockaddr_storage as *const libc::sockaddr_in);
            let bytes = sa.sin_addr.s_addr.to_ne_bytes();
            Some(IpAddr::V4(Ipv4Addr::from(bytes)))
        }
        libc::AF_INET6 => {
            let sa = &*(ss as *const libc::sockaddr_storage as *const libc::sockaddr_in6);
            Some(IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

struct OwnedFd(RawFd);

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { libc::close(self.0) };
        }
    }
}

// ============================================================================
// Backend 1: Raw ICMP / ICMPv6 Socket
// ============================================================================

struct PendingProbe {
    ttl: u8,
    sent_at: Instant,
}

fn run_raw_cycle(
    target_ip: IpAddr,
    max_ttl: u8,
    timeout: Duration,
    packet_size: usize,
    seq_counter: &mut u16,
    state: &Arc<Mutex<MtrState>>,
    stop_flag: &Arc<AtomicBool>,
) {
    let is_v6 = target_ip.is_ipv6();
    let (domain, proto) = if is_v6 {
        (libc::AF_INET6, libc::IPPROTO_ICMPV6)
    } else {
        (libc::AF_INET, libc::IPPROTO_ICMP)
    };
    let fd = unsafe { libc::socket(domain, libc::SOCK_RAW, proto) };
    if fd < 0 {
        return;
    }
    let _guard = OwnedFd(fd);

    // Non-blocking
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    let ident = (std::process::id() & 0xFFFF) as u16;
    let mut pending: HashMap<u16, PendingProbe> = HashMap::new();

    for ttl in 1..=max_ttl {
        if stop_flag.load(Ordering::Relaxed) {
            return;
        }
        if set_ttl(fd, is_v6, ttl).is_err() {
            continue;
        }
        let seq = *seq_counter;
        *seq_counter = seq_counter.wrapping_add(1);
        if *seq_counter == 0 {
            *seq_counter = 1;
        }
        let pkt = build_icmp_echo(is_v6, ident, seq, packet_size);
        let sent_at = Instant::now();
        if send_to_ip(fd, target_ip, &pkt).is_ok() {
            pending.insert(seq, PendingProbe { ttl, sent_at });
        }
    }

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 1500];

    while !pending.is_empty() && !stop_flag.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem_ms = (deadline - now).as_millis().min(100) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if prc <= 0 {
            continue;
        }

        loop {
            let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut slen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    &mut ss as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                    &mut slen,
                )
            };
            if n <= 0 {
                break;
            }
            let recv_at = Instant::now();
            let sender_ip = match unsafe { sockaddr_storage_to_ip(&ss) } {
                Some(ip) => ip,
                None => continue,
            };

            let data = &buf[..n as usize];
            if let Some((matched_seq, reached_target)) = parse_raw_icmp(is_v6, data, ident) {
                if let Some(probe) = pending.remove(&matched_seq) {
                    let rtt_ms = recv_at.duration_since(probe.sent_at).as_secs_f64() * 1000.0;
                    record_hop_reply(state, probe.ttl, sender_ip, rtt_ms, reached_target);
                }
            }
        }
    }

    // Any remaining probes timed out (only record for hops <= known target_ttl)
    let target_ttl = state.lock().ok().and_then(|s| s.target_ttl);
    for (_, probe) in pending {
        if let Some(tt) = target_ttl {
            if probe.ttl > tt {
                continue;
            }
        }
        record_hop_timeout(state, probe.ttl);
    }
}

fn parse_raw_icmp(is_v6: bool, data: &[u8], expected_ident: u16) -> Option<(u16, bool)> {
    if !is_v6 {
        // IPv4 raw socket includes IPv4 header
        if data.len() < 20 {
            return None;
        }
        let ihl = ((data[0] & 0x0f) as usize) * 4;
        if ihl < 20 || data.len() < ihl + 8 {
            return None;
        }
        let icmp = &data[ihl..];
        let icmp_type = icmp[0];
        if icmp_type == 0 {
            // Echo Reply
            let id = u16::from_be_bytes([icmp[4], icmp[5]]);
            let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
            if id == expected_ident {
                return Some((seq, true));
            }
        } else if icmp_type == 11 || icmp_type == 3 {
            // Time Exceeded (11) or Destination Unreachable (3)
            // Payload starts at offset 8: original IPv4 header + original ICMP header
            if icmp.len() < 8 + 20 {
                return None;
            }
            let inner_ip = &icmp[8..];
            let inner_ihl = ((inner_ip[0] & 0x0f) as usize) * 4;
            if inner_ihl < 20 || inner_ip.len() < inner_ihl + 8 {
                return None;
            }
            let inner_icmp = &inner_ip[inner_ihl..];
            if inner_icmp[0] == 8 {
                let id = u16::from_be_bytes([inner_icmp[4], inner_icmp[5]]);
                let seq = u16::from_be_bytes([inner_icmp[6], inner_icmp[7]]);
                if id == expected_ident {
                    return Some((seq, icmp_type == 3));
                }
            }
        }
        None
    } else {
        // IPv6 raw socket delivers ICMPv6 header directly
        if data.len() < 8 {
            return None;
        }
        let icmp_type = data[0];
        if icmp_type == 129 {
            // Echo Reply
            let id = u16::from_be_bytes([data[4], data[5]]);
            let seq = u16::from_be_bytes([data[6], data[7]]);
            if id == expected_ident {
                return Some((seq, true));
            }
        } else if icmp_type == 3 || icmp_type == 1 {
            // Time Exceeded (3) or Dest Unreachable (1)
            // 8 bytes ICMPv6 error header + 40 bytes original IPv6 header + 8 bytes original ICMPv6
            if data.len() < 8 + 40 + 8 {
                return None;
            }
            let inner_icmp = &data[48..];
            if inner_icmp[0] == 128 {
                let id = u16::from_be_bytes([inner_icmp[4], inner_icmp[5]]);
                let seq = u16::from_be_bytes([inner_icmp[6], inner_icmp[7]]);
                if id == expected_ident {
                    return Some((seq, icmp_type == 1));
                }
            }
        }
        None
    }
}

// ============================================================================
// Backend 2: Unprivileged DGRAM ICMP / ICMPv6 Socket (with IP_RECVERR)
// ============================================================================

#[repr(C)]
struct SockExtendedErr {
    ee_errno: u32,
    ee_origin: u8,
    ee_type: u8,
    ee_code: u8,
    ee_pad: u8,
    ee_info: u32,
    ee_data: u32,
}

const SO_EE_ORIGIN_ICMP: u8 = 2;
const SO_EE_ORIGIN_ICMP6: u8 = 3;

struct DgramPending {
    fd: OwnedFd,
    ttl: u8,
    sent_at: Instant,
    done: bool,
}

fn run_dgram_cycle(
    target_ip: IpAddr,
    max_ttl: u8,
    timeout: Duration,
    packet_size: usize,
    seq_counter: &mut u16,
    state: &Arc<Mutex<MtrState>>,
    stop_flag: &Arc<AtomicBool>,
) {
    let is_v6 = target_ip.is_ipv6();
    let (domain, proto, err_level, err_opt) = if is_v6 {
        (
            libc::AF_INET6,
            libc::IPPROTO_ICMPV6,
            libc::SOL_IPV6,
            libc::IPV6_RECVERR,
        )
    } else {
        (
            libc::AF_INET,
            libc::IPPROTO_ICMP,
            libc::SOL_IP,
            libc::IP_RECVERR,
        )
    };

    let mut probes: Vec<DgramPending> = Vec::with_capacity(max_ttl as usize);

    for ttl in 1..=max_ttl {
        if stop_flag.load(Ordering::Relaxed) {
            return;
        }
        let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, proto) };
        if fd < 0 {
            continue;
        }
        let owned = OwnedFd(fd);
        let one: libc::c_int = 1;
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL, 0);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            libc::setsockopt(
                fd,
                err_level,
                err_opt,
                &one as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        if set_ttl(fd, is_v6, ttl).is_err() {
            continue;
        }
        let seq = *seq_counter;
        *seq_counter = seq_counter.wrapping_add(1);
        if *seq_counter == 0 {
            *seq_counter = 1;
        }
        let pkt = build_icmp_echo(is_v6, 0, seq, packet_size);
        let sent_at = Instant::now();
        if send_to_ip(fd, target_ip, &pkt).is_ok() {
            probes.push(DgramPending {
                fd: owned,
                ttl,
                sent_at,
                done: false,
            });
        }
    }

    let deadline = Instant::now() + timeout;
    let mut remaining = probes.len();

    while remaining > 0 && !stop_flag.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem_ms = (deadline - now).as_millis().min(100) as libc::c_int;

        let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(remaining);
        let mut idx_map: Vec<usize> = Vec::with_capacity(remaining);
        for (i, p) in probes.iter().enumerate() {
            if !p.done {
                pfds.push(libc::pollfd {
                    fd: p.fd.0,
                    events: libc::POLLIN | libc::POLLERR,
                    revents: 0,
                });
                idx_map.push(i);
            }
        }
        if pfds.is_empty() {
            break;
        }

        let prc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, rem_ms) };
        if prc <= 0 {
            continue;
        }

        let recv_at = Instant::now();
        for (pi, pfd) in pfds.iter().enumerate() {
            if pfd.revents == 0 {
                continue;
            }
            let probe = &mut probes[idx_map[pi]];
            let rtt_ms = recv_at.duration_since(probe.sent_at).as_secs_f64() * 1000.0;

            if (pfd.revents & libc::POLLERR) != 0 {
                if let Some((addr, reached)) = read_errqueue_offender(probe.fd.0, target_ip) {
                    record_hop_reply(state, probe.ttl, addr, rtt_ms, reached);
                    probe.done = true;
                    remaining -= 1;
                    continue;
                }
            }

            if (pfd.revents & libc::POLLIN) != 0 {
                let mut buf = [0u8; 256];
                let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let mut slen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                let n = unsafe {
                    libc::recvfrom(
                        probe.fd.0,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                        &mut ss as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                        &mut slen,
                    )
                };
                if n > 0 {
                    let addr = unsafe { sockaddr_storage_to_ip(&ss) }.unwrap_or(target_ip);
                    record_hop_reply(state, probe.ttl, addr, rtt_ms, true);
                    probe.done = true;
                    remaining -= 1;
                }
            }
        }
    }

    let target_ttl = state.lock().ok().and_then(|s| s.target_ttl);
    for p in &probes {
        if !p.done {
            if let Some(tt) = target_ttl {
                if p.ttl > tt {
                    continue;
                }
            }
            record_hop_timeout(state, p.ttl);
        }
    }
}

fn read_errqueue_offender(fd: RawFd, target_ip: IpAddr) -> Option<(IpAddr, bool)> {
    let mut data_buf = [0u8; 256];
    let mut ctrl_buf = [0u8; 512];
    let mut iov = libc::iovec {
        iov_base: data_buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: data_buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = ctrl_buf.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_ERRQUEUE) };
    if n < 0 {
        return None;
    }

    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let level = (*cmsg).cmsg_level;
            let ty = (*cmsg).cmsg_type;
            if (level == libc::SOL_IP && ty == libc::IP_RECVERR)
                || (level == libc::SOL_IPV6 && ty == libc::IPV6_RECVERR)
            {
                let data_ptr = libc::CMSG_DATA(cmsg);
                let ee = &*(data_ptr as *const SockExtendedErr);
                if ee.ee_origin == SO_EE_ORIGIN_ICMP || ee.ee_origin == SO_EE_ORIGIN_ICMP6 {
                    // SO_EE_OFFENDER(ee) is immediately after SockExtendedErr
                    let offender_ptr =
                        data_ptr.add(std::mem::size_of::<SockExtendedErr>()) as *const libc::sockaddr;
                    let family = (*offender_ptr).sa_family as libc::c_int;
                    let addr = match family {
                        libc::AF_INET => {
                            let sa = &*(offender_ptr as *const libc::sockaddr_in);
                            Some(IpAddr::V4(Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes())))
                        }
                        libc::AF_INET6 => {
                            let sa = &*(offender_ptr as *const libc::sockaddr_in6);
                            Some(IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr)))
                        }
                        _ => None,
                    };
                    if let Some(ip) = addr {
                        let reached = ip == target_ip
                            || (ee.ee_origin == SO_EE_ORIGIN_ICMP && ee.ee_type == 3)
                            || (ee.ee_origin == SO_EE_ORIGIN_ICMP6 && ee.ee_type == 1);
                        return Some((ip, reached));
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    None
}

// ============================================================================
// Backend 3: System `ping` Subprocess Fallback
// ============================================================================

fn run_ping_cycle(
    target_ip: IpAddr,
    max_ttl: u8,
    timeout: Duration,
    packet_size: usize,
    state: &Arc<Mutex<MtrState>>,
    stop_flag: &Arc<AtomicBool>,
) {
    let timeout_secs = timeout.as_secs().max(1);
    let payload_len = packet_size.saturating_sub(28).clamp(8, 8972);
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
            }
            cmd.args([
                "-n",
                "-c",
                "1",
                "-s",
                &payload_len.to_string(),
                "-t",
                &ttl.to_string(),
                "-W",
                &timeout_secs.to_string(),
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
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );

            if let Some((ip, rtt_ms, reached)) = parse_ping_output(&text, target_ip, elapsed_ms) {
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

fn parse_ping_output(text: &str, target_ip: IpAddr, fallback_ms: f64) -> Option<(IpAddr, f64, bool)> {
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        // Echo Reply: "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.3 ms"
        if lower.contains("bytes from") {
            let ip = extract_ip_after(line, "from ").unwrap_or(target_ip);
            let rtt = extract_time_ms(line).unwrap_or(fallback_ms);
            return Some((ip, rtt, true));
        }
        // Time Exceeded: "From 192.168.1.1 icmp_seq=1 Time to live exceeded"
        if lower.contains("time to live exceeded")
            || lower.contains("time exceeded")
            || lower.contains("hop limit")
        {
            if let Some(ip) = extract_ip_after(line, "From ")
                .or_else(|| extract_ip_after(line, "from "))
            {
                let rtt = extract_time_ms(line).unwrap_or(fallback_ms);
                return Some((ip, rtt, ip == target_ip));
            }
        }
    }
    None
}

fn extract_ip_after(line: &str, marker: &str) -> Option<IpAddr> {
    let idx = line.find(marker)?;
    let rest = line[idx + marker.len()..].trim_start();
    for token in rest.split_whitespace().take(3) {
        let cleaned = token.trim_matches(|c: char| c == '(' || c == ')' || c == ':' || c == ',');
        if let Ok(ip) = cleaned.parse::<IpAddr>() {
            return Some(ip);
        }
    }
    None
}

fn extract_time_ms(line: &str) -> Option<f64> {
    let idx = line.find("time=")?;
    let rest = &line[idx + 5..];
    let num_str = rest.split_whitespace().next()?;
    num_str.parse::<f64>().ok()
}

// ============================================================================
// Backend 4: Unprivileged TCP Traceroute (SOCK_STREAM + IP_RECVERR)
// ============================================================================

struct TcpPending {
    fd: OwnedFd,
    ttl: u8,
    sent_at: Instant,
    done: bool,
}

fn connect_nonblock(fd: RawFd, target: IpAddr, port: u16) -> io::Result<()> {
    let rc = unsafe {
        match target {
            IpAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_port = port.to_be();
                sa.sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
                libc::connect(
                    fd,
                    &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
            IpAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_port = port.to_be();
                sa.sin6_addr.s6_addr = v6.octets();
                libc::connect(
                    fd,
                    &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn get_so_error(fd: RawFd) -> libc::c_int {
    let mut err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            &mut err as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        err
    } else {
        libc::EIO
    }
}

fn update_tcp_backend_status(state: &Arc<Mutex<MtrState>>, port: u16, status: &str) {
    if let Ok(mut st) = state.lock() {
        st.backend_name = format!("tcp:{} [{}]", port, status);
    }
}

fn run_tcp_cycle(
    target_ip: IpAddr,
    port: u16,
    max_ttl: u8,
    timeout: Duration,
    state: &Arc<Mutex<MtrState>>,
    stop_flag: &Arc<AtomicBool>,
) {
    let is_v6 = target_ip.is_ipv6();
    let (domain, err_level, err_opt) = if is_v6 {
        (libc::AF_INET6, libc::SOL_IPV6, libc::IPV6_RECVERR)
    } else {
        (libc::AF_INET, libc::SOL_IP, libc::IP_RECVERR)
    };

    let mut probes: Vec<TcpPending> = Vec::with_capacity(max_ttl as usize);
    let mut observed_port_status: Option<&'static str> = None;

    for ttl in 1..=max_ttl {
        if stop_flag.load(Ordering::Relaxed) {
            return;
        }
        let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, libc::IPPROTO_TCP) };
        if fd < 0 {
            continue;
        }
        let owned = OwnedFd(fd);
        let one: libc::c_int = 1;
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL, 0);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            libc::setsockopt(
                fd,
                err_level,
                err_opt,
                &one as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        if set_ttl(fd, is_v6, ttl).is_err() {
            continue;
        }

        let sent_at = Instant::now();
        match connect_nonblock(fd, target_ip, port) {
            Ok(()) => {
                let rtt_ms = sent_at.elapsed().as_secs_f64() * 1000.0;
                record_hop_reply(state, ttl, target_ip, rtt_ms, true);
                observed_port_status = Some("OPEN");
            }
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {
                probes.push(TcpPending {
                    fd: owned,
                    ttl,
                    sent_at,
                    done: false,
                });
            }
            Err(e) if e.raw_os_error() == Some(libc::ECONNREFUSED) => {
                let rtt_ms = sent_at.elapsed().as_secs_f64() * 1000.0;
                record_hop_reply(state, ttl, target_ip, rtt_ms, true);
                observed_port_status = Some("CLOSED");
            }
            Err(_) => {
                record_hop_timeout(state, ttl);
            }
        }
    }

    let deadline = Instant::now() + timeout;
    let mut remaining = probes.len();

    while remaining > 0 && !stop_flag.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem_ms = (deadline - now).as_millis().min(100) as libc::c_int;

        let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(remaining);
        let mut idx_map: Vec<usize> = Vec::with_capacity(remaining);
        for (i, p) in probes.iter().enumerate() {
            if !p.done {
                pfds.push(libc::pollfd {
                    fd: p.fd.0,
                    events: libc::POLLOUT | libc::POLLERR,
                    revents: 0,
                });
                idx_map.push(i);
            }
        }
        if pfds.is_empty() {
            break;
        }

        let prc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, rem_ms) };
        if prc <= 0 {
            continue;
        }

        let recv_at = Instant::now();
        for (pi, pfd) in pfds.iter().enumerate() {
            if pfd.revents == 0 {
                continue;
            }
            let probe = &mut probes[idx_map[pi]];
            let rtt_ms = recv_at.duration_since(probe.sent_at).as_secs_f64() * 1000.0;

            if (pfd.revents & libc::POLLERR) != 0 {
                if let Some((addr, reached)) = read_errqueue_offender(probe.fd.0, target_ip) {
                    record_hop_reply(state, probe.ttl, addr, rtt_ms, reached);
                    probe.done = true;
                    remaining -= 1;
                    continue;
                }
                let so_err = get_so_error(probe.fd.0);
                if so_err == libc::ECONNREFUSED {
                    record_hop_reply(state, probe.ttl, target_ip, rtt_ms, true);
                    observed_port_status = Some("CLOSED");
                    probe.done = true;
                    remaining -= 1;
                    continue;
                } else if so_err == 0 {
                    record_hop_reply(state, probe.ttl, target_ip, rtt_ms, true);
                    observed_port_status = Some("OPEN");
                    probe.done = true;
                    remaining -= 1;
                    continue;
                } else {
                    probe.done = true;
                    remaining -= 1;
                    record_hop_timeout(state, probe.ttl);
                    continue;
                }
            }

            if (pfd.revents & libc::POLLOUT) != 0 {
                let so_err = get_so_error(probe.fd.0);
                if so_err == 0 {
                    record_hop_reply(state, probe.ttl, target_ip, rtt_ms, true);
                    observed_port_status = Some("OPEN");
                    probe.done = true;
                    remaining -= 1;
                } else if so_err == libc::ECONNREFUSED {
                    record_hop_reply(state, probe.ttl, target_ip, rtt_ms, true);
                    observed_port_status = Some("CLOSED");
                    probe.done = true;
                    remaining -= 1;
                } else if let Some((addr, reached)) = read_errqueue_offender(probe.fd.0, target_ip) {
                    record_hop_reply(state, probe.ttl, addr, rtt_ms, reached);
                    probe.done = true;
                    remaining -= 1;
                } else {
                    probe.done = true;
                    remaining -= 1;
                    record_hop_timeout(state, probe.ttl);
                }
            }
        }
    }

    if let Some(status) = observed_port_status {
        update_tcp_backend_status(state, port, status);
    } else {
        update_tcp_backend_status(state, port, "FILTERED");
    }

    let target_ttl = state.lock().ok().and_then(|s| s.target_ttl);
    for p in &probes {
        if !p.done {
            if let Some(tt) = target_ttl {
                if p.ttl > tt {
                    continue;
                }
            }
            record_hop_timeout(state, p.ttl);
        }
    }
}
