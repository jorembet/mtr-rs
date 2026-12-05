use std::collections::{HashMap, VecDeque};
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::thread;

const HISTORY_LIMIT: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Loss,
    Snt,
    Rcv,
    Drop,
    Last,
    Avg,
    Ema,
    Best,
    Wrst,
    StDev,
    Jint,
    Javg,
    Jmax,
}

impl Field {
    pub const ALL: &'static [Field] = &[
        Field::Loss,
        Field::Snt,
        Field::Rcv,
        Field::Drop,
        Field::Last,
        Field::Avg,
        Field::Ema,
        Field::Best,
        Field::Wrst,
        Field::StDev,
        Field::Jint,
        Field::Javg,
        Field::Jmax,
    ];

    pub fn default_fields() -> Vec<Field> {
        vec![
            Field::Loss,
            Field::Snt,
            Field::Last,
            Field::Avg,
            Field::Ema,
            Field::Best,
            Field::Wrst,
            Field::StDev,
            Field::Javg,
        ]
    }

    pub fn key_char(self) -> char {
        match self {
            Field::Loss => 'L',
            Field::Snt => 'S',
            Field::Rcv => 'R',
            Field::Drop => 'D',
            Field::Last => 'N',
            Field::Avg => 'A',
            Field::Ema => 'E',
            Field::Best => 'B',
            Field::Wrst => 'W',
            Field::StDev => 'V',
            Field::Jint => 'J',
            Field::Javg => 'M',
            Field::Jmax => 'X',
        }
    }

    pub fn from_key_char(c: char) -> Option<Field> {
        match c.to_ascii_uppercase() {
            'L' => Some(Field::Loss),
            'S' => Some(Field::Snt),
            'R' => Some(Field::Rcv),
            'D' => Some(Field::Drop),
            'N' => Some(Field::Last),
            'A' => Some(Field::Avg),
            'E' => Some(Field::Ema),
            'B' => Some(Field::Best),
            'W' => Some(Field::Wrst),
            'V' => Some(Field::StDev),
            'J' => Some(Field::Jint),
            'M' => Some(Field::Javg),
            'X' => Some(Field::Jmax),
            _ => None,
        }
    }

    pub fn header(self) -> &'static str {
        match self {
            Field::Loss => "Loss%",
            Field::Snt => "Snt",
            Field::Rcv => "Rcv",
            Field::Drop => "Drop",
            Field::Last => "Last",
            Field::Avg => "Avg",
            Field::Ema => "EMA",
            Field::Best => "Best",
            Field::Wrst => "Wrst",
            Field::StDev => "StDev",
            Field::Jint => "Jint",
            Field::Javg => "Javg",
            Field::Jmax => "Jmax",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Field::Loss => "Loss ratio (%)",
            Field::Snt => "Sent packets",
            Field::Rcv => "Received packets",
            Field::Drop => "Dropped packets",
            Field::Last => "Newest RTT (ms)",
            Field::Avg => "Average RTT (ms)",
            Field::Ema => "Exponential Moving Avg RTT (ms)",
            Field::Best => "Best RTT (ms)",
            Field::Wrst => "Worst RTT (ms)",
            Field::StDev => "Standard deviation (ms)",
            Field::Jint => "Jitter interval / current (ms)",
            Field::Javg => "Average jitter (ms)",
            Field::Jmax => "Maximum jitter (ms)",
        }
    }

    pub fn width(self) -> usize {
        match self {
            Field::Loss => 6,
            Field::Snt | Field::Rcv | Field::Drop => 5,
            _ => 6,
        }
    }

    pub fn is_packet_group(self) -> bool {
        matches!(self, Field::Loss | Field::Snt | Field::Rcv | Field::Drop)
    }

    pub fn format_value(self, hop: &HopStats) -> String {
        let w = self.width();
        if hop.sent == 0 {
            return " ".repeat(w);
        }
        match self {
            Field::Loss => format!("{:>5.1}%", hop.loss_pct()),
            Field::Snt => format!("{:>width$}", hop.sent, width = w),
            Field::Rcv => format!("{:>width$}", hop.received, width = w),
            Field::Drop => format!("{:>width$}", hop.sent.saturating_sub(hop.received), width = w),
            Field::Last => format_opt_ms(hop.last_ms, w),
            Field::Avg => format_opt_ms(hop.avg_ms(), w),
            Field::Ema => format_opt_ms(hop.ema_ms, w),
            Field::Best => format_opt_ms(hop.best_ms, w),
            Field::Wrst => format_opt_ms(hop.worst_ms, w),
            Field::StDev => format_opt_ms(hop.stdev_ms(), w),
            Field::Jint => format_opt_ms(hop.jitter_last_ms, w),
            Field::Javg => format_opt_ms(hop.jitter_avg_ms(), w),
            Field::Jmax => format_opt_ms(hop.jitter_max_ms, w),
        }
    }
}

fn format_opt_ms(val: Option<f64>, width: usize) -> String {
    match val {
        Some(v) => format!("{:>width$.1}", v, width = width),
        None => format!("{:>width$.1}", 0.0, width = width),
    }
}

#[derive(Debug, Clone)]
pub struct HopStats {
    pub ttl: u8,
    pub addr: Option<IpAddr>,
    pub sent: u64,
    pub received: u64,
    pub last_ms: Option<f64>,
    pub ema_ms: Option<f64>,
    pub best_ms: Option<f64>,
    pub worst_ms: Option<f64>,
    mean_ms: f64,
    m2: f64,
    pub jitter_last_ms: Option<f64>,
    jitter_sum_ms: f64,
    jitter_count: u64,
    pub jitter_max_ms: Option<f64>,
    pub history: VecDeque<Option<f64>>,
    pub reached_target: bool,
}

impl HopStats {
    pub fn new(ttl: u8) -> Self {
        Self {
            ttl,
            addr: None,
            sent: 0,
            received: 0,
            last_ms: None,
            ema_ms: None,
            best_ms: None,
            worst_ms: None,
            mean_ms: 0.0,
            m2: 0.0,
            jitter_last_ms: None,
            jitter_sum_ms: 0.0,
            jitter_count: 0,
            jitter_max_ms: None,
            history: VecDeque::with_capacity(HISTORY_LIMIT),
            reached_target: false,
        }
    }

    pub fn reset(&mut self) {
        self.sent = 0;
        self.received = 0;
        self.last_ms = None;
        self.ema_ms = None;
        self.best_ms = None;
        self.worst_ms = None;
        self.mean_ms = 0.0;
        self.m2 = 0.0;
        self.jitter_last_ms = None;
        self.jitter_sum_ms = 0.0;
        self.jitter_count = 0;
        self.jitter_max_ms = None;
        self.history.clear();
    }

    pub fn record_reply(&mut self, addr: IpAddr, rtt_ms: f64, reached_target: bool) {
        self.sent += 1;
        self.received += 1;
        self.addr = Some(addr);
        if reached_target {
            self.reached_target = true;
        }

        if let Some(prev) = self.last_ms {
            let jitter = (rtt_ms - prev).abs();
            self.jitter_last_ms = Some(jitter);
            self.jitter_sum_ms += jitter;
            self.jitter_count += 1;
            self.jitter_max_ms = Some(match self.jitter_max_ms {
                Some(m) => m.max(jitter),
                None => jitter,
            });
        }

        // Exponential Moving Average (alpha = 0.25)
        const EMA_ALPHA: f64 = 0.25;
        self.ema_ms = Some(match self.ema_ms {
            Some(prev) => EMA_ALPHA * rtt_ms + (1.0 - EMA_ALPHA) * prev,
            None => rtt_ms,
        });

        self.last_ms = Some(rtt_ms);
        self.best_ms = Some(match self.best_ms {
            Some(b) => b.min(rtt_ms),
            None => rtt_ms,
        });
        self.worst_ms = Some(match self.worst_ms {
            Some(w) => w.max(rtt_ms),
            None => rtt_ms,
        });

        // Welford's online algorithm for mean & variance
        let n = self.received as f64;
        let delta = rtt_ms - self.mean_ms;
        self.mean_ms += delta / n;
        let delta2 = rtt_ms - self.mean_ms;
        self.m2 += delta * delta2;

        if self.history.len() == HISTORY_LIMIT {
            self.history.pop_front();
        }
        self.history.push_back(Some(rtt_ms));
    }

    pub fn record_timeout(&mut self) {
        self.sent += 1;
        if self.history.len() == HISTORY_LIMIT {
            self.history.pop_front();
        }
        self.history.push_back(None);
    }

    pub fn loss_pct(&self) -> f64 {
        if self.sent == 0 {
            0.0
        } else {
            ((self.sent - self.received) as f64 / self.sent as f64) * 100.0
        }
    }

    pub fn avg_ms(&self) -> Option<f64> {
        if self.received == 0 {
            None
        } else {
            Some(self.mean_ms)
        }
    }

    pub fn stdev_ms(&self) -> Option<f64> {
        if self.received < 2 {
            Some(0.0)
        } else {
            Some((self.m2 / (self.received as f64 - 1.0)).max(0.0).sqrt())
        }
    }

    pub fn jitter_avg_ms(&self) -> Option<f64> {
        if self.jitter_count == 0 {
            None
        } else {
            Some(self.jitter_sum_ms / self.jitter_count as f64)
        }
    }

    /// Return the last `width` RTT samples (None = packet loss) for Sparkline rendering.
    pub fn recent_samples(&self, width: usize) -> Vec<Option<f64>> {
        let len = self.history.len();
        let skip = len.saturating_sub(width);
        self.history.iter().skip(skip).copied().collect()
    }

    /// Render a compact Unicode sparkline (▁▂▃▄▅▆▇█, × for loss) for the last `width` samples.
    pub fn sparkline_unicode(&self, width: usize) -> String {
        const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
        let samples = self.recent_samples(width);
        if samples.is_empty() {
            return String::new();
        }
        let max_v = samples
            .iter()
            .filter_map(|&x| x)
            .fold(10.0_f64, f64::max);
        let min_v = samples
            .iter()
            .filter_map(|&x| x)
            .fold(max_v, f64::min);
        let span = (max_v - min_v).max(1.0);

        let mut out = String::with_capacity(samples.len() * 3);
        for s in samples {
            match s {
                None => out.push('×'),
                Some(v) => {
                    let norm = ((v - min_v) / span).clamp(0.0, 1.0);
                    let idx = (norm * 7.0).round() as usize;
                    out.push(BLOCKS[idx.min(7)]);
                }
            }
        }
        out
    }
}

pub struct MtrState {
    pub local_host: String,
    pub local_ip: String,
    pub target_host: String,
    pub target_ip: IpAddr,
    pub backend_name: String,
    pub hops: Vec<HopStats>,
    pub target_ttl: Option<u8>,
    pub cycles: u64,
    pub paused: bool,
    pub resolve_dns: bool,
    pub show_ips: bool,
    pub show_asn: bool,
    pub fields: Vec<Field>,
}

impl MtrState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        local_host: String,
        local_ip: String,
        target_host: String,
        target_ip: IpAddr,
        backend_name: String,
        max_ttl: u8,
        resolve_dns: bool,
        show_ips: bool,
        show_asn: bool,
    ) -> Self {
        let hops = (1..=max_ttl).map(HopStats::new).collect();
        Self {
            local_host,
            local_ip,
            target_host,
            target_ip,
            backend_name,
            hops,
            target_ttl: None,
            cycles: 0,
            paused: false,
            resolve_dns,
            show_ips,
            show_asn,
            fields: Field::default_fields(),
        }
    }

    pub fn reset(&mut self) {
        for hop in &mut self.hops {
            hop.reset();
        }
        self.cycles = 0;
    }

    /// Number of hops to display: up to target_ttl if known,
    /// otherwise up to the furthest responding hop (+1 waiting row if still discovering).
    pub fn visible_hops(&self) -> usize {
        if let Some(t) = self.target_ttl {
            return (t as usize).min(self.hops.len());
        }
        let mut last_seen = 0usize;
        for (idx, hop) in self.hops.iter().enumerate() {
            if hop.addr.is_some() {
                last_seen = idx + 1;
            }
        }
        if last_seen == 0 {
            // Show first hop as waiting while initial probes run
            1.min(self.hops.len())
        } else {
            (last_seen + 1).min(self.hops.len())
        }
    }

    /// Compute latency jump (in ms) from the previous responding hop to hop `idx`.
    /// Returns `Some(delta)` when both hops have valid average RTT.
    pub fn hop_latency_delta(&self, idx: usize) -> Option<f64> {
        let cur_avg = self.hops.get(idx)?.avg_ms()?;
        for prev_i in (0..idx).rev() {
            if let Some(prev_avg) = self.hops[prev_i].avg_ms() {
                return Some(cur_avg - prev_avg);
            }
        }
        None
    }

    /// Distinguish between router ICMP rate limiting and actual persistent packet loss.
    pub fn diagnose_hop_loss(&self, idx: usize) -> LossDiagnosis {
        let visible = self.visible_hops();
        let Some(hop) = self.hops.get(idx) else {
            return LossDiagnosis::Clean;
        };
        if hop.sent < 3 {
            return LossDiagnosis::Clean;
        }
        let loss = hop.loss_pct();
        if loss < 1.0 {
            return LossDiagnosis::Clean;
        }

        // Find the last responding hop (typically destination)
        let last_resp = (0..visible)
            .rev()
            .find(|&i| self.hops[i].received > 0);

        if let Some(dest_idx) = last_resp {
            if idx < dest_idx {
                let dest_loss = self.hops[dest_idx].loss_pct();
                // Intermediate hop has high loss, but downstream destination has clean/much lower loss
                if dest_loss < 5.0 && (loss - dest_loss) >= 5.0 {
                    return LossDiagnosis::RateLimited;
                }
            }
        }

        LossDiagnosis::ActualLoss
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LossDiagnosis {
    Clean,
    RateLimited,
    ActualLoss,
}

#[derive(Clone)]
enum DnsEntry {
    Pending,
    Resolved(String),
    Failed,
}

#[derive(Clone)]
pub struct DnsCache {
    entries: Arc<Mutex<HashMap<IpAddr, DnsEntry>>>,
}

impl DnsCache {
    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn display_host(&self, ip: IpAddr, resolve_dns: bool) -> String {
        self.display_host_formatted(ip, resolve_dns, false)
    }

    pub fn display_host_formatted(&self, ip: IpAddr, resolve_dns: bool, show_ips: bool) -> String {
        if !resolve_dns {
            return ip.to_string();
        }
        let mut map = match self.entries.lock() {
            Ok(m) => m,
            Err(_) => return ip.to_string(),
        };
        match map.get(&ip) {
            Some(DnsEntry::Resolved(name)) => {
                if show_ips {
                    format!("{} ({})", name, ip)
                } else {
                    name.clone()
                }
            }
            Some(DnsEntry::Pending) | Some(DnsEntry::Failed) => ip.to_string(),
            None => {
                map.insert(ip, DnsEntry::Pending);
                let entries_bg = Arc::clone(&self.entries);
                thread::spawn(move || {
                    let resolved = reverse_dns_lookup(ip);
                    if let Ok(mut m) = entries_bg.lock() {
                        match resolved {
                            Some(name) => {
                                m.insert(ip, DnsEntry::Resolved(name));
                            }
                            None => {
                                m.insert(ip, DnsEntry::Failed);
                            }
                        }
                    }
                });
                ip.to_string()
            }
        }
    }

    pub fn has_pending(&self) -> bool {
        self.entries
            .lock()
            .map(|m| m.values().any(|v| matches!(v, DnsEntry::Pending)))
            .unwrap_or(false)
    }
}

#[cfg(unix)]
fn reverse_dns_lookup(ip: IpAddr) -> Option<String> {
    let mut host_buf = [0u8; 256];
    let rc = unsafe {
        match ip {
            IpAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
                libc::getnameinfo(
                    &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    host_buf.as_mut_ptr() as *mut libc::c_char,
                    host_buf.len() as _,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
            IpAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_addr.s6_addr = v6.octets();
                libc::getnameinfo(
                    &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    host_buf.as_mut_ptr() as *mut libc::c_char,
                    host_buf.len() as _,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };
    if rc == 0 {
        let cstr = unsafe { CStr::from_ptr(host_buf.as_ptr() as *const libc::c_char) };
        if let Ok(s) = cstr.to_str() {
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

#[cfg(windows)]
fn reverse_dns_lookup(ip: IpAddr) -> Option<String> {
    use std::ffi::c_char;
    use std::sync::Once;

    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    const NI_NAMEREQD: i32 = 0x04;

    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAStartup(version: u16, wsa_data: *mut u8) -> i32;
        fn getnameinfo(
            sa: *const u8,
            salen: i32,
            host: *mut c_char,
            hostlen: u32,
            serv: *mut c_char,
            servlen: u32,
            flags: i32,
        ) -> i32;
    }

    static WSA_INIT: Once = Once::new();
    WSA_INIT.call_once(|| {
        let mut wsa_data = [0u8; 512];
        unsafe {
            WSAStartup(0x0202, wsa_data.as_mut_ptr());
        }
    });

    let mut host_buf = [0u8; 256];
    let rc = unsafe {
        match ip {
            IpAddr::V4(v4) => {
                let sa = SockAddrIn {
                    sin_family: AF_INET,
                    sin_port: 0,
                    sin_addr: v4.octets(),
                    sin_zero: [0; 8],
                };
                getnameinfo(
                    &sa as *const SockAddrIn as *const u8,
                    std::mem::size_of::<SockAddrIn>() as i32,
                    host_buf.as_mut_ptr() as *mut c_char,
                    host_buf.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    NI_NAMEREQD,
                )
            }
            IpAddr::V6(v6) => {
                let sa = SockAddrIn6 {
                    sin6_family: AF_INET6,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: v6.octets(),
                    sin6_scope_id: 0,
                };
                getnameinfo(
                    &sa as *const SockAddrIn6 as *const u8,
                    std::mem::size_of::<SockAddrIn6>() as i32,
                    host_buf.as_mut_ptr() as *mut c_char,
                    host_buf.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    NI_NAMEREQD,
                )
            }
        }
    };
    if rc == 0 {
        let cstr = unsafe { CStr::from_ptr(host_buf.as_ptr() as *const c_char) };
        if let Ok(s) = cstr.to_str() {
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

#[cfg(unix)]
pub fn get_local_hostname() -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc == 0 {
        let cstr = unsafe { CStr::from_ptr(buf.as_ptr() as *const libc::c_char) };
        if let Ok(s) = cstr.to_str() {
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    "localhost".to_string()
}

#[cfg(windows)]
pub fn get_local_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "localhost".to_string())
}

pub fn detect_local_ip(target: IpAddr) -> String {
    use std::net::UdpSocket;
    let bind_addr = match target {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    if let Ok(sock) = UdpSocket::bind(bind_addr) {
        let remote = match target {
            IpAddr::V4(v4) => std::net::SocketAddr::new(IpAddr::V4(v4), 80),
            IpAddr::V6(v6) => std::net::SocketAddr::new(IpAddr::V6(v6), 80),
        };
        if sock.connect(remote).is_ok() {
            if let Ok(local) = sock.local_addr() {
                return local.ip().to_string();
            }
        }
    }
    match target {
        IpAddr::V4(_) => Ipv4Addr::LOCALHOST.to_string(),
        IpAddr::V6(_) => Ipv6Addr::LOCALHOST.to_string(),
    }
}
