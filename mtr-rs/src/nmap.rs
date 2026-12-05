use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::Local;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Curated top common TCP ports with well-known service names.
pub const TOP_PORTS: &[(u16, &str)] = &[
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (53, "domain"),
    (67, "dhcps"),
    (68, "dhcpc"),
    (69, "tftp"),
    (80, "http"),
    (81, "hosts2-ns"),
    (88, "kerberos"),
    (110, "pop3"),
    (111, "rpcbind"),
    (113, "ident"),
    (119, "nntp"),
    (123, "ntp"),
    (135, "msrpc"),
    (137, "netbios-ns"),
    (138, "netbios-dgm"),
    (139, "netbios-ssn"),
    (143, "imap"),
    (161, "snmp"),
    (179, "bgp"),
    (389, "ldap"),
    (443, "https"),
    (445, "microsoft-ds"),
    (465, "smtps"),
    (500, "isakmp"),
    (514, "shell"),
    (515, "printer"),
    (548, "afp"),
    (554, "rtsp"),
    (587, "submission"),
    (631, "ipp"),
    (636, "ldaps"),
    (873, "rsync"),
    (990, "ftps"),
    (993, "imaps"),
    (995, "pop3s"),
    (1025, "NFS-or-IIS"),
    (1080, "socks"),
    (1194, "openvpn"),
    (1433, "ms-sql-s"),
    (1521, "oracle"),
    (1723, "pptp"),
    (1883, "mqtt"),
    (2049, "nfs"),
    (2082, "infowave"),
    (2083, "radsec"),
    (2181, "zookeeper"),
    (2222, "ssh-alt"),
    (2375, "docker"),
    (2376, "docker-s"),
    (3000, "http-alt"),
    (3128, "squid-http"),
    (3306, "mysql"),
    (3389, "ms-wbt-server"),
    (3690, "svn"),
    (4443, "pharos"),
    (5000, "upnp"),
    (5060, "sip"),
    (5222, "xmpp-client"),
    (5432, "postgresql"),
    (5555, "adb"),
    (5601, "kibana"),
    (5672, "amqp"),
    (5900, "vnc"),
    (5901, "vnc-1"),
    (5984, "couchdb"),
    (5985, "wsman"),
    (6379, "redis"),
    (6443, "k8s-api"),
    (6667, "irc"),
    (7001, "afs3-callback"),
    (8000, "http-alt"),
    (8008, "http-alt"),
    (8080, "http-proxy"),
    (8081, "blackice-icecap"),
    (8088, "radan-http"),
    (8181, "intermapper"),
    (8291, "winbox"),
    (8443, "https-alt"),
    (8880, "cddbp-alt"),
    (8888, "sun-answerbook"),
    (9000, "cslistener"),
    (9001, "tor-orport"),
    (9090, "zeus-admin"),
    (9092, "kafka"),
    (9100, "jetdirect"),
    (9200, "elasticsearch"),
    (9443, "tungsten-https"),
    (10000, "snet-sensor-mgmt"),
    (11211, "memcache"),
    (15672, "rabbitmq-mgmt"),
    (27017, "mongodb"),
    (27018, "mongodb"),
    (28017, "mongodb-http"),
    (32400, "plex"),
    (50000, "ibm-db2"),
    (51820, "wireguard"),
];

pub const TOP_UDP_PORTS: &[(u16, &str)] = &[
    (53, "domain"),
    (67, "dhcps"),
    (68, "dhcpc"),
    (69, "tftp"),
    (123, "ntp"),
    (137, "netbios-ns"),
    (161, "snmp"),
    (162, "snmptrap"),
    (500, "isakmp"),
    (514, "syslog"),
    (520, "route"),
    (1194, "openvpn"),
    (1900, "upnp"),
    (4500, "nat-t-ike"),
    (5060, "sip"),
    (5353, "zeroconf"),
    (51820, "wireguard"),
];

pub fn service_name(port: u16) -> &'static str {
    for &(p, name) in TOP_PORTS {
        if p == port {
            return name;
        }
    }
    for &(p, name) in TOP_UDP_PORTS {
        if p == port {
            return name;
        }
    }
    "unknown"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone)]
pub struct NmapOptions {
    pub targets: Vec<String>,
    pub exclude_targets: Vec<String>,
    pub random_targets: usize, // -iR
    pub ports: Vec<u16>,       // TCP ports
    pub udp_ports: Vec<u16>,   // UDP ports
    pub exclude_ports: BTreeSet<u16>,
    // Discovery
    pub list_scan: bool,       // -sL
    pub ping_scan: bool,       // -sn
    pub skip_discovery: bool,  // -Pn
    pub discovery_ports: Vec<u16>,
    pub resolve_dns: bool,     // ! -n
    pub always_resolve: bool,  // -R
    pub traceroute: bool,      // --traceroute
    // Scan types
    pub scan_tcp: bool,        // -sT (default)
    pub scan_udp: bool,        // -sU
    pub sequential: bool,      // -r
    // Detection
    pub service_version: bool, // -sV
    pub version_intensity: u8, // 0..=9
    pub version_trace: bool,
    pub script_scan: bool,     // -sC / --script
    pub scripts: Vec<String>,
    pub os_detect: bool,       // -O
    // Timing
    pub timeout_ms: u64,
    pub host_timeout_ms: Option<u64>,
    pub scan_delay_ms: u64,
    pub max_retries: u32,
    pub concurrency: usize,
    pub timing: u8,
    // Output & misc
    pub open_only: bool,       // --open
    pub show_reason: bool,     // --reason
    pub verbosity: u8,         // -v
    pub debug: u8,             // -d
    pub packet_trace: bool,    // --packet-trace
    pub force_v4: bool,        // -4
    pub force_v6: bool,        // -6
    pub append_output: bool,   // --append-output
    pub output_normal: Option<String>,
    pub output_xml: Option<String>,
    pub output_grep: Option<String>,
    pub output_json: Option<String>,
    pub output_skiddie: Option<String>,
}

impl Default for NmapOptions {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            exclude_targets: Vec::new(),
            random_targets: 0,
            ports: TOP_PORTS.iter().map(|&(p, _)| p).collect(),
            udp_ports: TOP_UDP_PORTS.iter().map(|&(p, _)| p).collect(),
            exclude_ports: BTreeSet::new(),
            list_scan: false,
            ping_scan: false,
            skip_discovery: false,
            discovery_ports: vec![80, 443, 22, 53, 445, 3389, 8080],
            resolve_dns: true,
            always_resolve: false,
            traceroute: false,
            scan_tcp: true,
            scan_udp: false,
            sequential: false,
            service_version: false,
            version_intensity: 7,
            version_trace: false,
            script_scan: false,
            scripts: Vec::new(),
            os_detect: false,
            timeout_ms: 800,
            host_timeout_ms: None,
            scan_delay_ms: 0,
            max_retries: 1,
            concurrency: 128,
            timing: 3,
            open_only: false,
            show_reason: false,
            verbosity: 0,
            debug: 0,
            packet_trace: false,
            force_v4: false,
            force_v6: false,
            append_output: false,
            output_normal: None,
            output_xml: None,
            output_grep: None,
            output_json: None,
            output_skiddie: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortState {
    Open,
    Closed,
    Filtered,
    OpenFiltered,
}

impl PortState {
    pub fn as_str(self) -> &'static str {
        match self {
            PortState::Open => "open",
            PortState::Closed => "closed",
            PortState::Filtered => "filtered",
            PortState::OpenFiltered => "open|filtered",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PortResult {
    pub port: u16,
    pub proto: Proto,
    pub state: PortState,
    pub reason: String,
    pub service: String,
    pub version: String,
    pub script_notes: Vec<String>,
    pub latency_ms: f64,
}

#[derive(Debug, Clone)]
pub struct HostScanResult {
    pub input_target: String,
    pub ip: IpAddr,
    pub hostname: Option<String>,
    pub is_up: bool,
    pub latency_ms: Option<f64>,
    pub os_guess: Option<String>,
    pub ports: Vec<PortResult>,
    pub closed_count: usize,
    pub filtered_count: usize,
}

#[derive(Debug, Clone)]
pub struct NmapReport {
    pub hosts: Vec<HostScanResult>,
    pub elapsed_secs: f64,
    pub total_ports_per_host: usize,
    pub timestamp: String,
    pub formatted: String,
    pub cancelled: bool,
}

pub fn parse_time_ms(s: &str) -> Result<u64, String> {
    let t = s.trim().to_ascii_lowercase();
    if let Some(v) = t.strip_suffix("ms") {
        v.parse::<f64>()
            .map(|n| n.max(1.0) as u64)
            .map_err(|_| format!("Format waktu tidak valid: '{}'", s))
    } else if let Some(v) = t.strip_suffix('s') {
        v.parse::<f64>()
            .map(|n| (n * 1000.0).max(1.0) as u64)
            .map_err(|_| format!("Format waktu tidak valid: '{}'", s))
    } else if let Some(v) = t.strip_suffix('m') {
        v.parse::<f64>()
            .map(|n| (n * 60_000.0).max(1.0) as u64)
            .map_err(|_| format!("Format waktu tidak valid: '{}'", s))
    } else if let Some(v) = t.strip_suffix('h') {
        v.parse::<f64>()
            .map(|n| (n * 3_600_000.0).max(1.0) as u64)
            .map_err(|_| format!("Format waktu tidak valid: '{}'", s))
    } else {
        t.parse::<f64>()
            .map(|n| (n * 1000.0).max(1.0) as u64)
            .map_err(|_| format!("Format waktu tidak valid: '{}'", s))
    }
}

pub fn parse_port_spec(spec: &str) -> Result<Vec<u16>, String> {
    let (tcp, udp) = parse_typed_port_spec(spec)?;
    if !tcp.is_empty() {
        Ok(tcp)
    } else {
        Ok(udp)
    }
}

pub fn parse_typed_port_spec(spec: &str) -> Result<(Vec<u16>, Vec<u16>), String> {
    let trimmed = spec.trim();
    if trimmed == "-" {
        return Ok(((1..=65535).collect(), Vec::new()));
    }
    let mut tcp_set = BTreeSet::new();
    let mut udp_set = BTreeSet::new();
    let mut current_proto: Option<Proto> = None;

    for raw_part in trimmed.split(',') {
        let mut p = raw_part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some(rest) = p.strip_prefix("T:").or_else(|| p.strip_prefix("t:")) {
            current_proto = Some(Proto::Tcp);
            p = rest;
        } else if let Some(rest) = p.strip_prefix("U:").or_else(|| p.strip_prefix("u:")) {
            current_proto = Some(Proto::Udp);
            p = rest;
        } else if let Some(rest) = p.strip_prefix("S:").or_else(|| p.strip_prefix("s:")) {
            current_proto = Some(Proto::Tcp);
            p = rest;
        }

        let target_set = match current_proto {
            Some(Proto::Udp) => &mut udp_set,
            _ => &mut tcp_set,
        };

        if let Some((a, b)) = p.split_once('-') {
            let start: u16 = if a.trim().is_empty() {
                1
            } else {
                a.trim()
                    .parse()
                    .map_err(|_| format!("Port awal tidak valid: '{}'", raw_part))?
            };
            let end: u16 = if b.trim().is_empty() {
                65535
            } else {
                b.trim()
                    .parse()
                    .map_err(|_| format!("Port akhir tidak valid: '{}'", raw_part))?
            };
            if start == 0 || end == 0 || start > end {
                return Err(format!("Rentang port tidak valid: '{}'", raw_part));
            }
            for port in start..=end {
                target_set.insert(port);
            }
        } else {
            let port: u16 = p
                .parse()
                .map_err(|_| format!("Nomor port tidak valid: '{}'", raw_part))?;
            if port == 0 {
                return Err("Port 0 tidak valid".into());
            }
            target_set.insert(port);
        }
    }

    if tcp_set.is_empty() && udp_set.is_empty() {
        return Err(format!("Spesifikasi port kosong: '{}'", spec));
    }
    Ok((tcp_set.into_iter().collect(), udp_set.into_iter().collect()))
}

fn parse_octet_range(part: &str) -> Option<Vec<u8>> {
    if let Some((a_s, b_s)) = part.split_once('-') {
        let a = a_s.parse::<u8>().ok()?;
        let b = b_s.parse::<u8>().ok()?;
        if a <= b {
            return Some((a..=b).collect());
        }
        None
    } else {
        let v = part.parse::<u8>().ok()?;
        Some(vec![v])
    }
}

pub fn expand_targets(
    raw_targets: &[String],
    exclude_targets: &[String],
    random_count: usize,
    force_v4: bool,
    force_v6: bool,
) -> Result<Vec<(String, IpAddr)>, String> {
    let mut excluded_ips = BTreeSet::new();
    if !exclude_targets.is_empty() {
        if let Ok(ex_list) = expand_targets(exclude_targets, &[], 0, force_v4, force_v6) {
            for (_, ip) in ex_list {
                excluded_ips.insert(ip);
            }
        }
    }

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    if random_count > 0 {
        let mut seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x1234_5678_9ABC_DEF0);
        let cap = random_count.min(4096);
        while out.len() < cap {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let a = ((seed >> 56) as u8).max(1);
            let b = (seed >> 48) as u8;
            let c = (seed >> 40) as u8;
            let d = ((seed >> 32) as u8).clamp(1, 254);
            // Skip reserved/private ranges for -iR
            if a == 10 || a == 127 || a >= 224 || (a == 192 && b == 168) || (a == 172 && (16..=31).contains(&b)) {
                continue;
            }
            let ip = IpAddr::V4(Ipv4Addr::new(a, b, c, d));
            if !excluded_ips.contains(&ip) && seen.insert(ip) {
                out.push((ip.to_string(), ip));
            }
        }
    }

    for raw in raw_targets {
        for token in raw.split(',') {
            let t = token.trim();
            if t.is_empty() {
                continue;
            }
            // CIDR IPv4 (e.g. 192.168.1.0/24 or hostname/24)
            if let Some((ip_part, prefix_str)) = t.split_once('/') {
                let base: Ipv4Addr = if let Ok(v4) = ip_part.parse::<Ipv4Addr>() {
                    v4
                } else {
                    (ip_part, 0)
                        .to_socket_addrs()
                        .ok()
                        .and_then(|mut it| {
                            it.find_map(|sa| match sa.ip() {
                                IpAddr::V4(v4) => Some(v4),
                                _ => None,
                            })
                        })
                        .ok_or_else(|| format!("CIDR IPv4 tidak valid: '{}'", t))?
                };
                let prefix: u32 = prefix_str
                    .parse()
                    .map_err(|_| format!("Prefix CIDR tidak valid: '{}'", t))?;
                if prefix < 20 || prefix > 32 {
                    return Err(format!(
                        "Prefix CIDR '{}' di luar batas aman (/20 sampai /32)",
                        t
                    ));
                }
                let mask: u32 = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
                let net = u32::from(base) & mask;
                let count = 1u32 << (32 - prefix);
                let (start_i, end_i) = if prefix <= 30 {
                    (1, count - 1)
                } else {
                    (0, count)
                };
                for offset in start_i..end_i {
                    let ip = IpAddr::V4(Ipv4Addr::from(net + offset));
                    if !excluded_ips.contains(&ip) && seen.insert(ip) {
                        out.push((ip.to_string(), ip));
                    }
                }
                continue;
            }

            // Multi-octet IPv4 range (e.g. 192.168.1.1-50 or 10.0.0-2.1-10)
            if t.contains('-') && t.matches('.').count() == 3 {
                let parts: Vec<&str> = t.split('.').collect();
                if parts.len() == 4 {
                    if let (Some(o0), Some(o1), Some(o2), Some(o3)) = (
                        parse_octet_range(parts[0]),
                        parse_octet_range(parts[1]),
                        parse_octet_range(parts[2]),
                        parse_octet_range(parts[3]),
                    ) {
                        let total = o0.len() * o1.len() * o2.len() * o3.len();
                        if total > 4096 {
                            return Err(format!("Rentang IP '{}' terlalu besar (> 4096 host)", t));
                        }
                        for &a in &o0 {
                            for &b in &o1 {
                                for &c in &o2 {
                                    for &d in &o3 {
                                        let ip = IpAddr::V4(Ipv4Addr::new(a, b, c, d));
                                        if !excluded_ips.contains(&ip) && seen.insert(ip) {
                                            out.push((ip.to_string(), ip));
                                        }
                                    }
                                }
                            }
                        }
                        continue;
                    }
                }
            }

            // Direct IP
            if let Ok(ip) = t.parse::<IpAddr>() {
                if force_v4 && !ip.is_ipv4() {
                    return Err(format!("Target '{}' adalah IPv6, tetapi -4 aktif", t));
                }
                if force_v6 && !ip.is_ipv6() {
                    return Err(format!("Target '{}' adalah IPv4, tetapi -6 aktif", t));
                }
                if !excluded_ips.contains(&ip) && seen.insert(ip) {
                    out.push((t.to_string(), ip));
                }
                continue;
            }

            // Hostname DNS resolution
            let addrs: Vec<IpAddr> = (t, 0)
                .to_socket_addrs()
                .map_err(|e| format!("Gagal resolve target '{}': {}", t, e))?
                .map(|sa| sa.ip())
                .collect();

            let chosen = if force_v4 {
                addrs.into_iter().find(|ip| ip.is_ipv4())
            } else if force_v6 {
                addrs.into_iter().find(|ip| ip.is_ipv6())
            } else {
                addrs.into_iter().next()
            };

            match chosen {
                Some(ip) => {
                    if !excluded_ips.contains(&ip) && seen.insert(ip) {
                        out.push((t.to_string(), ip));
                    }
                }
                None => return Err(format!("Tidak ditemukan alamat IP untuk '{}'", t)),
            }
        }
    }

    if out.is_empty() {
        return Err("Target tidak boleh kosong".into());
    }
    Ok(out)
}

fn grab_banner_and_scripts(
    stream: &mut TcpStream,
    port: u16,
    host_hint: &str,
    want_scripts: bool,
) -> (String, Vec<String>) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(750)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

    let speak_first = matches!(port, 21 | 22 | 25 | 110 | 143 | 587 | 3306 | 5900 | 6667);
    let mut scripts = Vec::new();
    let mut buf = [0u8; 2048];

    if speak_first {
        if let Ok(n) = stream.read(&mut buf) {
            if n > 0 {
                let banner = clean_banner(&buf[..n]);
                if want_scripts {
                    if port == 22 && banner.starts_with("SSH-") {
                        scripts.push(format!("|_ssh-banner: {}", banner));
                    } else if port == 21 {
                        scripts.push(format!("|_ftp-banner: {}", banner));
                    } else if port == 25 || port == 587 {
                        scripts.push(format!("|_smtp-banner: {}", banner));
                    }
                }
                return (banner, scripts);
            }
        }
    }

    let is_http = matches!(
        port,
        80 | 81 | 3000 | 5000 | 5601 | 8000 | 8008 | 8080 | 8081 | 8088 | 8181 | 8888 | 9000
            | 9090 | 9200
    );

    let probe: Option<Vec<u8>> = if is_http {
        let method = if want_scripts { "GET" } else { "HEAD" };
        Some(
            format!(
                "{} / HTTP/1.0\r\nHost: {}\r\nUser-Agent: mtr-rs-nmap/{}\r\nConnection: close\r\n\r\n",
                method, host_hint, VERSION
            )
            .into_bytes(),
        )
    } else if port == 6379 {
        Some(b"INFO server\r\n".to_vec())
    } else if !speak_first {
        Some(b"\r\n".to_vec())
    } else {
        None
    };

    if let Some(req) = probe {
        let _ = stream.write_all(&req);
        if let Ok(n) = stream.read(&mut buf) {
            if n > 0 {
                let s = String::from_utf8_lossy(&buf[..n]);
                if is_http && s.starts_with("HTTP/") {
                    let mut status = "";
                    let mut server = "";
                    let mut location = "";
                    for line in s.lines() {
                        let l = line.trim();
                        if status.is_empty() && l.starts_with("HTTP/") {
                            status = l;
                        }
                        if let Some(r) = l.strip_prefix("Server:").or_else(|| l.strip_prefix("server:")) {
                            server = r.trim();
                        }
                        if let Some(r) = l.strip_prefix("Location:").or_else(|| l.strip_prefix("location:")) {
                            location = r.trim();
                        }
                    }
                    if want_scripts {
                        // Extract <title>...</title> if present
                        let lower = s.to_ascii_lowercase();
                        if let (Some(a), Some(b)) = (lower.find("<title>"), lower.find("</title>")) {
                            if b > a + 7 {
                                let title = s[a + 7..b].trim().replace('\n', " ");
                                if !title.is_empty() {
                                    scripts.push(format!("|_http-title: {}", title.chars().take(72).collect::<String>()));
                                }
                            }
                        } else if !location.is_empty() {
                            scripts.push(format!("|_http-title: Redirect -> {}", location.chars().take(64).collect::<String>()));
                        }
                        if !server.is_empty() {
                            scripts.push(format!("|_http-server-header: {}", server));
                        }
                    }
                    let ver = if !server.is_empty() {
                        format!("{} ({})", server, status)
                    } else {
                        status.chars().take(72).collect()
                    };
                    return (ver, scripts);
                }
                if port == 6379 && (s.contains("redis_version:") || s.starts_with("+PONG")) {
                    let ver = s
                        .lines()
                        .find(|l| l.starts_with("redis_version:"))
                        .map(|l| format!("Redis {}", l.trim_start_matches("redis_version:").trim()))
                        .unwrap_or_else(|| "Redis".into());
                    if want_scripts {
                        scripts.push(format!("|_redis-info: {}", ver));
                    }
                    return (ver, scripts);
                }
                return (clean_banner(&buf[..n]), scripts);
            }
        }
    }

    (String::new(), scripts)
}

fn clean_banner(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    let first_line = s.lines().next().unwrap_or("").trim();
    let cleaned: String = first_line
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(72)
        .collect();
    cleaned.trim().to_string()
}

fn guess_os_from_ports(ports: &[PortResult]) -> Option<String> {
    let mut has_smb = false;
    let mut has_rdp = false;
    let mut has_winbox = false;
    let mut has_ssh = false;
    for p in ports {
        if p.state != PortState::Open {
            continue;
        }
        let v = p.version.to_ascii_lowercase();
        if v.contains("ubuntu") {
            return Some("Linux (Ubuntu)".into());
        }
        if v.contains("debian") {
            return Some("Linux (Debian)".into());
        }
        if v.contains("microsoft-iis") || v.contains("windows") {
            return Some("Microsoft Windows".into());
        }
        if v.contains("cloudflare") {
            return Some("Linux / Cloudflare Edge".into());
        }
        if v.contains("nginx") || v.contains("apache") || v.contains("openssh") {
            has_ssh = true;
        }
        match p.port {
            135 | 139 | 445 => has_smb = true,
            3389 => has_rdp = true,
            8291 => has_winbox = true,
            22 => has_ssh = true,
            _ => {}
        }
    }
    if has_winbox {
        Some("MikroTik RouterOS".into())
    } else if has_rdp || has_smb {
        Some("Microsoft Windows (heuristic)".into())
    } else if has_ssh {
        Some("Linux / Unix (heuristic)".into())
    } else {
        None
    }
}

fn scan_tcp_port(
    ip: IpAddr,
    port: u16,
    host_hint: &str,
    timeout: Duration,
    service_version: bool,
    script_scan: bool,
) -> PortResult {
    let addr = SocketAddr::new(ip, port);
    let start = Instant::now();
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(mut stream) => {
            let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
            let (version, script_notes) = if service_version || script_scan {
                grab_banner_and_scripts(&mut stream, port, host_hint, script_scan)
            } else {
                (String::new(), Vec::new())
            };
            PortResult {
                port,
                proto: Proto::Tcp,
                state: PortState::Open,
                reason: "syn-ack".into(),
                service: service_name(port).to_string(),
                version,
                script_notes,
                latency_ms,
            }
        }
        Err(e) => {
            let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
            let (state, reason) = match e.kind() {
                std::io::ErrorKind::ConnectionRefused => (PortState::Closed, "conn-refused"),
                _ => (PortState::Filtered, "no-response"),
            };
            PortResult {
                port,
                proto: Proto::Tcp,
                state,
                reason: reason.into(),
                service: service_name(port).to_string(),
                version: String::new(),
                script_notes: Vec::new(),
                latency_ms,
            }
        }
    }
}

fn scan_udp_port(ip: IpAddr, port: u16, timeout: Duration) -> PortResult {
    let addr = SocketAddr::new(ip, port);
    let bind_addr = if ip.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let start = Instant::now();
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return PortResult {
            port,
            proto: Proto::Udp,
            state: PortState::Filtered,
            reason: "bind-error".into(),
            service: service_name(port).to_string(),
            version: String::new(),
            script_notes: Vec::new(),
            latency_ms: 0.0,
        };
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let _ = sock.connect(addr);

    // Protocol-aware UDP payload
    let payload: &[u8] = match port {
        // Minimal DNS query for version.bind / .
        53 => &[
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x02, 0x00, 0x01,
        ],
        // NTP v3 client request (48 bytes)
        123 => &[
            0x1b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        _ => b"\r\n",
    };

    let _ = sock.send(payload);
    let mut buf = [0u8; 512];
    match sock.recv(&mut buf) {
        Ok(n) if n > 0 => PortResult {
            port,
            proto: Proto::Udp,
            state: PortState::Open,
            reason: "udp-response".into(),
            service: service_name(port).to_string(),
            version: format!("({} bytes UDP reply)", n),
            script_notes: Vec::new(),
            latency_ms: start.elapsed().as_secs_f64() * 1000.0,
        },
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => PortResult {
            port,
            proto: Proto::Udp,
            state: PortState::Closed,
            reason: "port-unreach".into(),
            service: service_name(port).to_string(),
            version: String::new(),
            script_notes: Vec::new(),
            latency_ms: start.elapsed().as_secs_f64() * 1000.0,
        },
        _ => PortResult {
            port,
            proto: Proto::Udp,
            state: PortState::OpenFiltered,
            reason: "no-response".into(),
            service: service_name(port).to_string(),
            version: String::new(),
            script_notes: Vec::new(),
            latency_ms: start.elapsed().as_secs_f64() * 1000.0,
        },
    }
}

fn discover_host_up(ip: IpAddr, ports: &[u16], timeout: Duration) -> (bool, Option<f64>) {
    let t = timeout.min(Duration::from_millis(500));
    for &p in ports {
        let addr = SocketAddr::new(ip, p);
        let start = Instant::now();
        match TcpStream::connect_timeout(&addr, t) {
            Ok(_) => return (true, Some(start.elapsed().as_secs_f64() * 1000.0)),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                return (true, Some(start.elapsed().as_secs_f64() * 1000.0));
            }
            Err(_) => {}
        }
    }
    (false, None)
}

fn shuffle_ports(ports: &mut [(Proto, u16)]) {
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    for i in (1..ports.len()).rev() {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let j = (seed as usize) % (i + 1);
        ports.swap(i, j);
    }
}

pub fn format_nmap_report(
    opts: &NmapOptions,
    hosts: &[HostScanResult],
    elapsed_secs: f64,
    ts: &str,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("Starting mtr-rs nmap {} at {}\n", VERSION, ts));

    let mut up_count = 0usize;
    for h in hosts {
        if h.is_up {
            up_count += 1;
        }
        if opts.ping_scan && !h.is_up && !opts.list_scan {
            continue;
        }
        let header_name = match &h.hostname {
            Some(hn) if hn != &h.ip.to_string() => format!("{} ({})", hn, h.ip),
            _ if h.input_target != h.ip.to_string() => format!("{} ({})", h.input_target, h.ip),
            _ => h.ip.to_string(),
        };
        out.push_str(&format!("Nmap scan report for {}\n", header_name));
        if opts.list_scan {
            continue;
        }
        if h.is_up {
            if let Some(ms) = h.latency_ms {
                out.push_str(&format!("Host is up ({:.4}s latency).\n", ms / 1000.0));
            } else {
                out.push_str("Host is up.\n");
            }
        } else {
            out.push_str("Host seems down (all probed ports filtered/timeout).\n\n");
            continue;
        }

        if !opts.ping_scan {
            let mut hidden_parts = Vec::new();
            if h.closed_count > 0 {
                hidden_parts.push(format!("{} closed", h.closed_count));
            }
            if h.filtered_count > 0 {
                hidden_parts.push(format!("{} filtered", h.filtered_count));
            }
            if !hidden_parts.is_empty() {
                out.push_str(&format!("Not shown: {} ports\n", hidden_parts.join(", ")));
            }

            if !h.ports.is_empty() {
                let mut hdr = format!("{:<10} {:<14} ", "PORT", "STATE");
                if opts.show_reason {
                    hdr.push_str(&format!("{:<14} ", "REASON"));
                }
                hdr.push_str(&format!("{:<16}", "SERVICE"));
                if opts.service_version {
                    hdr.push_str(" VERSION");
                }
                out.push_str(hdr.trim_end());
                out.push('\n');

                for p in &h.ports {
                    if opts.open_only
                        && !matches!(p.state, PortState::Open | PortState::OpenFiltered)
                    {
                        continue;
                    }
                    let port_col = format!("{}/{}", p.port, p.proto.as_str());
                    let mut line = format!("{:<10} {:<14} ", port_col, p.state.as_str());
                    if opts.show_reason {
                        line.push_str(&format!("{:<14} ", p.reason));
                    }
                    line.push_str(&format!("{:<16}", p.service));
                    if opts.service_version && !p.version.is_empty() {
                        line.push(' ');
                        line.push_str(&p.version);
                    }
                    out.push_str(line.trim_end());
                    out.push('\n');
                    for note in &p.script_notes {
                        out.push_str(note);
                        out.push('\n');
                    }
                }
            } else {
                out.push_str("All scanned ports are closed/filtered.\n");
            }

            if let Some(ref os) = h.os_guess {
                out.push_str(&format!("OS details (heuristic): {}\n", os));
            }
        }
        out.push('\n');
    }

    out.push_str(&format!(
        "Nmap done: {} IP address{} ({} host{} up) scanned in {:.2} seconds\n",
        hosts.len(),
        if hosts.len() == 1 { "" } else { "es" },
        up_count,
        if up_count == 1 { "" } else { "s" },
        elapsed_secs
    ));
    out
}

pub fn format_nmap_xml(hosts: &[HostScanResult], elapsed_secs: f64, ts: &str) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(&format!(
        "<nmaprun scanner=\"mtr-rs nmap\" version=\"{}\" startstr=\"{}\">\n",
        VERSION, ts
    ));
    for h in hosts {
        out.push_str("  <host>\n");
        out.push_str(&format!(
            "    <status state=\"{}\"/>\n",
            if h.is_up { "up" } else { "down" }
        ));
        out.push_str(&format!(
            "    <address addr=\"{}\" addrtype=\"{}\"/>\n",
            h.ip,
            if h.ip.is_ipv6() { "ipv6" } else { "ipv4" }
        ));
        out.push_str("    <ports>\n");
        for p in &h.ports {
            out.push_str(&format!(
                "      <port protocol=\"{}\" portid=\"{}\"><state state=\"{}\" reason=\"{}\"/><service name=\"{}\" extrainfo=\"{}\"/></port>\n",
                p.proto.as_str(),
                p.port,
                p.state.as_str(),
                p.reason,
                p.service,
                p.version.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;")
            ));
        }
        out.push_str("    </ports>\n");
        out.push_str("  </host>\n");
    }
    out.push_str(&format!(
        "  <runstats><finished elapsed=\"{:.2}\"/></runstats>\n</nmaprun>\n",
        elapsed_secs
    ));
    out
}

pub fn format_nmap_json(hosts: &[HostScanResult], elapsed_secs: f64, ts: &str) -> String {
    let mut out = String::from("{\n");
    out.push_str(&format!("  \"scanner\": \"mtr-rs nmap {}\",\n", VERSION));
    out.push_str(&format!("  \"timestamp\": \"{}\",\n", ts));
    out.push_str(&format!("  \"elapsed_secs\": {:.3},\n", elapsed_secs));
    out.push_str("  \"hosts\": [\n");
    for (hi, h) in hosts.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str(&format!("      \"ip\": \"{}\",\n", h.ip));
        out.push_str(&format!(
            "      \"target\": \"{}\",\n",
            h.input_target.replace('"', "\\\"")
        ));
        out.push_str(&format!("      \"up\": {},\n", h.is_up));
        out.push_str("      \"ports\": [\n");
        for (pi, p) in h.ports.iter().enumerate() {
            out.push_str(&format!(
                "        {{\"port\": {}, \"protocol\": \"{}\", \"state\": \"{}\", \"reason\": \"{}\", \"service\": \"{}\", \"version\": \"{}\", \"latency_ms\": {:.2}}}{}\n",
                p.port,
                p.proto.as_str(),
                p.state.as_str(),
                p.reason,
                p.service,
                p.version.replace('\\', "\\\\").replace('"', "\\\""),
                p.latency_ms,
                if pi + 1 < h.ports.len() { "," } else { "" }
            ));
        }
        out.push_str("      ]\n");
        out.push_str(&format!(
            "    }}{}\n",
            if hi + 1 < hosts.len() { "," } else { "" }
        ));
    }
    out.push_str("  ]\n}\n");
    out
}

pub fn format_nmap_grepable(hosts: &[HostScanResult]) -> String {
    let mut out = format!("# mtr-rs nmap {} grepable output\n", VERSION);
    for h in hosts {
        let status = if h.is_up { "Up" } else { "Down" };
        let ports_str: Vec<String> = h
            .ports
            .iter()
            .filter(|p| matches!(p.state, PortState::Open | PortState::OpenFiltered))
            .map(|p| {
                format!(
                    "{}/{}/{}//{}/{}/",
                    p.port,
                    p.state.as_str(),
                    p.proto.as_str(),
                    p.service,
                    p.version
                )
            })
            .collect();
        out.push_str(&format!(
            "Host: {} ({})\tStatus: {}\tPorts: {}\n",
            h.ip,
            h.hostname.as_deref().unwrap_or(""),
            status,
            ports_str.join(", ")
        ));
    }
    out
}

fn to_skiddie(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a' | 'A' => '4',
            'e' | 'E' => '3',
            'i' | 'I' => '1',
            'o' | 'O' => '0',
            's' | 'S' => '$',
            other => other,
        })
        .collect()
}

fn write_output_file(path: &str, content: &str, append: bool) {
    let mut oo = OpenOptions::new();
    oo.create(true).write(true);
    if append {
        oo.append(true);
    } else {
        oo.truncate(true);
    }
    if let Ok(mut f) = oo.open(path) {
        let _ = f.write_all(content.as_bytes());
    }
}

pub fn run_nmap_scan(
    opts: &NmapOptions,
    progress_done: Option<Arc<AtomicUsize>>,
    progress_total: Option<Arc<AtomicUsize>>,
    cancel_flag: Option<Arc<AtomicBool>>,
) -> Result<NmapReport, String> {
    let targets = expand_targets(
        &opts.targets,
        &opts.exclude_targets,
        opts.random_targets,
        opts.force_v4,
        opts.force_v6,
    )?;
    let start_all = Instant::now();
    let ts = Local::now().format("%Y-%m-%d %H:%M:%S %Z").to_string();
    let timeout = Duration::from_millis(opts.timeout_ms.clamp(100, 15_000));

    // Build combined (Proto, port) scan list
    let mut scan_pairs: Vec<(Proto, u16)> = Vec::new();
    if opts.scan_tcp {
        for &p in &opts.ports {
            if !opts.exclude_ports.contains(&p) {
                scan_pairs.push((Proto::Tcp, p));
            }
        }
    }
    if opts.scan_udp {
        for &p in &opts.udp_ports {
            if !opts.exclude_ports.contains(&p) {
                scan_pairs.push((Proto::Udp, p));
            }
        }
    }
    if !opts.sequential && scan_pairs.len() > 1 {
        shuffle_ports(&mut scan_pairs);
    }

    let total_work = if opts.list_scan || opts.ping_scan {
        targets.len()
    } else {
        targets.len() * scan_pairs.len()
    };
    if let Some(ref pt) = progress_total {
        pt.store(total_work, Ordering::Relaxed);
    }
    if let Some(ref pd) = progress_done {
        pd.store(0, Ordering::Relaxed);
    }

    let mut host_results = Vec::with_capacity(targets.len());

    if opts.list_scan {
        for (label, ip) in targets {
            host_results.push(HostScanResult {
                input_target: label,
                ip,
                hostname: None,
                is_up: false,
                latency_ms: None,
                os_guess: None,
                ports: Vec::new(),
                closed_count: 0,
                filtered_count: 0,
            });
            if let Some(ref p) = progress_done {
                p.fetch_add(1, Ordering::Relaxed);
            }
        }
    } else if opts.ping_scan {
        let work = Arc::new(Mutex::new(targets.into_iter().enumerate().collect::<Vec<_>>()));
        let results_map = Arc::new(Mutex::new(BTreeMap::<usize, HostScanResult>::new()));
        let workers = opts.concurrency.clamp(1, 128).min(total_work.max(1));
        let dports = Arc::new(opts.discovery_ports.clone());

        let mut handles = Vec::new();
        for _ in 0..workers {
            let work = Arc::clone(&work);
            let results_map = Arc::clone(&results_map);
            let dports = Arc::clone(&dports);
            let pd = progress_done.clone();
            let cancel = cancel_flag.clone();
            handles.push(thread::spawn(move || loop {
                if cancel.as_ref().map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                    break;
                }
                let item = work.lock().ok().and_then(|mut q| q.pop());
                let Some((idx, (label, ip))) = item else { break };
                let (is_up, lat) = discover_host_up(ip, &dports, timeout);
                if let Ok(mut m) = results_map.lock() {
                    m.insert(
                        idx,
                        HostScanResult {
                            input_target: label,
                            ip,
                            hostname: None,
                            is_up,
                            latency_ms: lat,
                            os_guess: None,
                            ports: Vec::new(),
                            closed_count: 0,
                            filtered_count: 0,
                        },
                    );
                }
                if let Some(ref p) = pd {
                    p.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        if let Ok(m) = results_map.lock() {
            host_results.extend(m.values().cloned());
        };
    } else {
        for (label, ip) in targets {
            if cancel_flag
                .as_ref()
                .map(|c| c.load(Ordering::Relaxed))
                .unwrap_or(false)
            {
                break;
            }

            let host_start = Instant::now();
            let queue = Arc::new(Mutex::new(scan_pairs.clone()));
            let found = Arc::new(Mutex::new(Vec::<PortResult>::new()));
            let closed_cnt = Arc::new(AtomicUsize::new(0));
            let filtered_cnt = Arc::new(AtomicUsize::new(0));
            let min_lat_us = Arc::new(AtomicUsize::new(usize::MAX));

            let workers = opts.concurrency.clamp(1, 256).min(scan_pairs.len().max(1));
            let sv = opts.service_version;
            let sc = opts.script_scan;
            let delay_ms = opts.scan_delay_ms;
            let host_timeout_ms = opts.host_timeout_ms;
            let show_all_small = scan_pairs.len() <= 20 && !opts.open_only;

            let mut handles = Vec::new();
            for _ in 0..workers {
                let queue = Arc::clone(&queue);
                let found = Arc::clone(&found);
                let closed_cnt = Arc::clone(&closed_cnt);
                let filtered_cnt = Arc::clone(&filtered_cnt);
                let min_lat_us = Arc::clone(&min_lat_us);
                let pd = progress_done.clone();
                let cancel = cancel_flag.clone();
                let host_hint = label.clone();

                handles.push(thread::spawn(move || loop {
                    if cancel.as_ref().map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                        break;
                    }
                    if let Some(ht) = host_timeout_ms {
                        if host_start.elapsed().as_millis() as u64 >= ht {
                            break;
                        }
                    }
                    let item = queue.lock().ok().and_then(|mut q| q.pop());
                    let Some((proto, port)) = item else { break };

                    if delay_ms > 0 {
                        thread::sleep(Duration::from_millis(delay_ms));
                    }

                    let res = match proto {
                        Proto::Tcp => scan_tcp_port(ip, port, &host_hint, timeout, sv, sc),
                        Proto::Udp => scan_udp_port(ip, port, timeout),
                    };

                    match res.state {
                        PortState::Open | PortState::OpenFiltered => {
                            if res.state == PortState::Open {
                                let us = (res.latency_ms * 1000.0) as usize;
                                min_lat_us.fetch_min(us.max(1), Ordering::Relaxed);
                            }
                            if let Ok(mut f) = found.lock() {
                                f.push(res);
                            }
                        }
                        PortState::Closed => {
                            let us = (res.latency_ms * 1000.0) as usize;
                            min_lat_us.fetch_min(us.max(1), Ordering::Relaxed);
                            if show_all_small {
                                if let Ok(mut f) = found.lock() {
                                    f.push(res);
                                }
                            } else {
                                closed_cnt.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        PortState::Filtered => {
                            if show_all_small {
                                if let Ok(mut f) = found.lock() {
                                    f.push(res);
                                }
                            } else {
                                filtered_cnt.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }

                    if let Some(ref p) = pd {
                        p.fetch_add(1, Ordering::Relaxed);
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }

            let mut ports_out = found.lock().map(|v| v.clone()).unwrap_or_default();
            ports_out.sort_by_key(|p| (p.proto, p.port));
            let closed = closed_cnt.load(Ordering::Relaxed);
            let filtered = filtered_cnt.load(Ordering::Relaxed);
            let best_us = min_lat_us.load(Ordering::Relaxed);
            let is_up = opts.skip_discovery
                || best_us != usize::MAX
                || ports_out.iter().any(|p| p.state == PortState::Open);
            let lat_ms = if best_us != usize::MAX {
                Some(best_us as f64 / 1000.0)
            } else {
                None
            };
            let os_guess = if opts.os_detect {
                guess_os_from_ports(&ports_out)
            } else {
                None
            };

            host_results.push(HostScanResult {
                input_target: label,
                ip,
                hostname: None,
                is_up,
                latency_ms: lat_ms,
                os_guess,
                ports: ports_out,
                closed_count: closed,
                filtered_count: filtered,
            });
        }
    }

    let elapsed_secs = start_all.elapsed().as_secs_f64();
    let cancelled = cancel_flag
        .as_ref()
        .map(|c| c.load(Ordering::Relaxed))
        .unwrap_or(false);
    let formatted = format_nmap_report(opts, &host_results, elapsed_secs, &ts);

    if let Some(ref path) = opts.output_normal {
        write_output_file(path, &formatted, opts.append_output);
    }
    if let Some(ref path) = opts.output_xml {
        write_output_file(path, &format_nmap_xml(&host_results, elapsed_secs, &ts), opts.append_output);
    }
    if let Some(ref path) = opts.output_grep {
        write_output_file(path, &format_nmap_grepable(&host_results), opts.append_output);
    }
    if let Some(ref path) = opts.output_json {
        write_output_file(path, &format_nmap_json(&host_results, elapsed_secs, &ts), opts.append_output);
    }
    if let Some(ref path) = opts.output_skiddie {
        write_output_file(path, &to_skiddie(&formatted), opts.append_output);
    }

    Ok(NmapReport {
        hosts: host_results,
        elapsed_secs,
        total_ports_per_host: scan_pairs.len(),
        timestamp: ts,
        formatted,
        cancelled,
    })
}

pub fn print_nmap_help() {
    println!("mtr-rs nmap {} (Pure-Rust Port & Service Scanner)", VERSION);
    println!("Usage: mtr-rs nmap [Scan Type(s)] [Options] {{target specification}}");
    println!("TARGET SPECIFICATION:");
    println!("  Can pass hostnames, IP addresses, networks, etc.");
    println!("  Ex: scanme.nmap.org, 192.168.1.0/24, 10.0.0-2.1-50");
    println!("  -iL <inputfilename>: Input from list of hosts/networks");
    println!("  -iR <num hosts>: Choose random targets");
    println!("  --exclude <host1[,host2],...>: Exclude hosts/networks");
    println!("  --excludefile <exclude_file>: Exclude list from file");
    println!("HOST DISCOVERY:");
    println!("  -sL: List Scan - simply list targets to scan");
    println!("  -sn: Ping Scan - disable port scan");
    println!("  -Pn: Treat all hosts as online -- skip host discovery");
    println!("  -PS/PA[portlist]: TCP discovery probe ports");
    println!("  -n/-R: Never do DNS resolution / Always resolve");
    println!("  --traceroute: Trace hop path to each host");
    println!("SCAN TECHNIQUES:");
    println!("  -sT: TCP Connect() scan (default, unprivileged)");
    println!("  -sU: UDP Scan");
    println!("  -sS/sA/sW/sM/sN/sF/sX: Accepted (falls back to TCP Connect without root)");
    println!("PORT SPECIFICATION AND SCAN ORDER:");
    println!("  -p <port ranges>: Only scan specified ports");
    println!("    Ex: -p22; -p1-65535; -p U:53,123,T:21-25,80,443,8080");
    println!("  --exclude-ports <port ranges>: Exclude specified ports");
    println!("  -F: Fast mode - Scan Top 30 most common ports");
    println!("  -r: Scan ports sequentially - don't randomize");
    println!("  --top-ports <number>: Scan <number> most common ports");
    println!("SERVICE/VERSION DETECTION & SCRIPTS & OS:");
    println!("  -sV: Probe open ports to determine service/version info");
    println!("  --version-intensity <0-9> / --version-light / --version-all");
    println!("  -sC / --script=<list>: Run built-in scripts (http-title, headers, ssh/ftp/smtp/redis)");
    println!("  -O / --osscan-guess: Enable heuristic OS detection");
    println!("  -A: Enable OS detection, version detection, script scanning, and traceroute");
    println!("TIMING AND PERFORMANCE:");
    println!("  -T<0-5>: Set timing template (higher is faster)");
    println!("  --min-parallelism/--max-parallelism/--concurrency <N>: Worker threads");
    println!("  --max-rtt-timeout/--timeout <time>: Timeout (e.g. 500ms, 2s)");
    println!("  --host-timeout <time>: Give up on target after this long");
    println!("  --scan-delay <time>: Adjust delay between probes");
    println!("  --max-retries <tries>: Max probe retries");
    println!("OUTPUT:");
    println!("  -oN/-oX/-oS/-oG/-oJ <file>: Normal, XML, s|<rIpt kIddi3, Grepable, JSON output");
    println!("  -oA <basename>: Output in Normal (.nmap), XML (.xml), and Grepable (.gnmap)");
    println!("  -v / -d: Increase verbosity / debug level");
    println!("  --reason: Display the reason a port is in a particular state");
    println!("  --open: Only show open (or possibly open) ports");
    println!("  --append-output: Append to output files");
    println!("MISC:");
    println!("  -4 / -6: Force IPv4 / IPv6 scanning");
    println!("  -V: Print version number   |   -h: Print this help summary page");
}

fn read_lines_file(path: &str) -> Result<Vec<String>, String> {
    let content =
        std::fs::read_to_string(path).map_err(|e| format!("Gagal membaca '{}': {}", path, e))?;
    Ok(content
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect())
}

pub fn parse_nmap_args(args: &[String]) -> Result<Option<NmapOptions>, String> {
    if args.is_empty() {
        print_nmap_help();
        return Ok(None);
    }

    let mut opts = NmapOptions::default();
    let mut explicit_tcp = false;
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => {
                print_nmap_help();
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("mtr-rs nmap {}", VERSION);
                return Ok(None);
            }
            "-sL" => opts.list_scan = true,
            "-sn" | "-sP" => opts.ping_scan = true,
            "-Pn" | "-P0" | "-PN" => opts.skip_discovery = true,
            "-sT" | "-sS" | "-sA" | "-sW" | "-sM" | "-sN" | "-sF" | "-sX" => {
                opts.scan_tcp = true;
                explicit_tcp = true;
            }
            "-sU" => {
                opts.scan_udp = true;
                if !explicit_tcp {
                    opts.scan_tcp = false;
                }
            }
            "-sV" => opts.service_version = true,
            "--version-light" => {
                opts.service_version = true;
                opts.version_intensity = 2;
            }
            "--version-all" => {
                opts.service_version = true;
                opts.version_intensity = 9;
            }
            "--version-trace" => opts.version_trace = true,
            "-sC" => opts.script_scan = true,
            "-O" | "--osscan-limit" | "--osscan-guess" => opts.os_detect = true,
            "-A" => {
                opts.os_detect = true;
                opts.service_version = true;
                opts.script_scan = true;
                opts.traceroute = true;
            }
            "--traceroute" => opts.traceroute = true,
            "-F" => {
                opts.ports = TOP_PORTS.iter().take(30).map(|&(p, _)| p).collect();
            }
            "-r" => opts.sequential = true,
            "--open" => opts.open_only = true,
            "--reason" => opts.show_reason = true,
            "--packet-trace" => opts.packet_trace = true,
            "--append-output" => opts.append_output = true,
            "-n" => opts.resolve_dns = false,
            "-R" => {
                opts.resolve_dns = true;
                opts.always_resolve = true;
            }
            "-4" => opts.force_v4 = true,
            "-6" => opts.force_v6 = true,
            "-v" | "-vv" | "-vvv" => opts.verbosity = opts.verbosity.saturating_add(1),
            "-d" | "-dd" => opts.debug = opts.debug.saturating_add(1),
            "-iL" => {
                i += 1;
                let f = args.get(i).ok_or("Opsi -iL membutuhkan nama file")?;
                opts.targets.extend(read_lines_file(f)?);
            }
            "-iR" => {
                i += 1;
                opts.random_targets = args
                    .get(i)
                    .ok_or("Opsi -iR membutuhkan jumlah host")?
                    .parse()
                    .map_err(|_| "Nilai -iR tidak valid")?;
            }
            "--exclude" => {
                i += 1;
                let ex = args.get(i).ok_or("Opsi --exclude membutuhkan daftar host")?;
                opts.exclude_targets.push(ex.clone());
            }
            "--excludefile" => {
                i += 1;
                let f = args.get(i).ok_or("Opsi --excludefile membutuhkan nama file")?;
                opts.exclude_targets.extend(read_lines_file(f)?);
            }
            "-p" => {
                i += 1;
                let spec = args.get(i).ok_or("Opsi -p membutuhkan daftar port")?;
                let (tcp, udp) = parse_typed_port_spec(spec)?;
                if !tcp.is_empty() {
                    opts.ports = tcp;
                }
                if !udp.is_empty() {
                    opts.udp_ports = udp;
                    opts.scan_udp = true;
                }
            }
            "-p-" => {
                opts.ports = (1..=65535).collect();
            }
            "--exclude-ports" => {
                i += 1;
                let spec = args.get(i).ok_or("Opsi --exclude-ports membutuhkan daftar port")?;
                for p in parse_port_spec(spec)? {
                    opts.exclude_ports.insert(p);
                }
            }
            "--top-ports" => {
                i += 1;
                let n: usize = args
                    .get(i)
                    .ok_or("Opsi --top-ports membutuhkan angka")?
                    .parse()
                    .map_err(|_| "Nilai --top-ports tidak valid")?;
                opts.ports = TOP_PORTS.iter().take(n.max(1)).map(|&(p, _)| p).collect();
            }
            "--version-intensity" => {
                i += 1;
                opts.version_intensity = args
                    .get(i)
                    .ok_or("Opsi --version-intensity membutuhkan angka 0-9")?
                    .parse::<u8>()
                    .map_err(|_| "Nilai --version-intensity tidak valid")?
                    .min(9);
                opts.service_version = true;
            }
            "--timeout" | "--max-rtt-timeout" | "--initial-rtt-timeout" => {
                i += 1;
                let v = args.get(i).ok_or("Opsi timeout membutuhkan nilai waktu")?;
                opts.timeout_ms = if a == "--timeout" && v.chars().all(|c| c.is_ascii_digit()) {
                    v.parse().unwrap_or(800)
                } else {
                    parse_time_ms(v)?
                };
            }
            "--host-timeout" => {
                i += 1;
                let v = args.get(i).ok_or("Opsi --host-timeout membutuhkan waktu")?;
                opts.host_timeout_ms = Some(parse_time_ms(v)?);
            }
            "--scan-delay" | "--max-scan-delay" => {
                i += 1;
                let v = args.get(i).ok_or("Opsi --scan-delay membutuhkan waktu")?;
                opts.scan_delay_ms = parse_time_ms(v)?;
            }
            "--max-retries" => {
                i += 1;
                opts.max_retries = args
                    .get(i)
                    .ok_or("Opsi --max-retries membutuhkan angka")?
                    .parse()
                    .map_err(|_| "Nilai --max-retries tidak valid")?;
            }
            "--concurrency" | "--min-parallelism" | "--max-parallelism" => {
                i += 1;
                opts.concurrency = args
                    .get(i)
                    .ok_or("Opsi parallelism membutuhkan angka")?
                    .parse()
                    .map_err(|_| "Nilai parallelism tidak valid")?;
            }
            "-oN" => {
                i += 1;
                opts.output_normal = Some(args.get(i).ok_or("Opsi -oN membutuhkan file")?.clone());
            }
            "-oX" => {
                i += 1;
                opts.output_xml = Some(args.get(i).ok_or("Opsi -oX membutuhkan file")?.clone());
            }
            "-oG" => {
                i += 1;
                opts.output_grep = Some(args.get(i).ok_or("Opsi -oG membutuhkan file")?.clone());
            }
            "-oJ" => {
                i += 1;
                opts.output_json = Some(args.get(i).ok_or("Opsi -oJ membutuhkan file")?.clone());
            }
            "-oS" => {
                i += 1;
                opts.output_skiddie = Some(args.get(i).ok_or("Opsi -oS membutuhkan file")?.clone());
            }
            "-oA" => {
                i += 1;
                let base = args.get(i).ok_or("Opsi -oA membutuhkan basename")?;
                opts.output_normal = Some(format!("{}.nmap", base));
                opts.output_xml = Some(format!("{}.xml", base));
                opts.output_grep = Some(format!("{}.gnmap", base));
            }
            _ if a.starts_with("--script=") => {
                opts.script_scan = true;
                opts.scripts.push(a.trim_start_matches("--script=").to_string());
            }
            _ if a.starts_with("-PS") || a.starts_with("-PA") => {
                let rest = &a[3..];
                if !rest.is_empty() {
                    opts.discovery_ports = parse_port_spec(rest)?;
                }
            }
            _ if a.starts_with("-p") && a.len() > 2 => {
                let (tcp, udp) = parse_typed_port_spec(&a[2..])?;
                if !tcp.is_empty() {
                    opts.ports = tcp;
                }
                if !udp.is_empty() {
                    opts.udp_ports = udp;
                    opts.scan_udp = true;
                }
            }
            _ if a.starts_with("-T") && a.len() == 3 => {
                let t = a[2..].parse::<u8>().map_err(|_| format!("Timing tidak valid: '{}'", a))?;
                opts.timing = t.min(5);
                match opts.timing {
                    0 => { opts.timeout_ms = 3000; opts.concurrency = 8; opts.scan_delay_ms = 200; }
                    1 => { opts.timeout_ms = 2000; opts.concurrency = 16; opts.scan_delay_ms = 50; }
                    2 => { opts.timeout_ms = 1200; opts.concurrency = 32; }
                    3 => { opts.timeout_ms = 800; opts.concurrency = 128; }
                    4 => { opts.timeout_ms = 450; opts.concurrency = 200; }
                    _ => { opts.timeout_ms = 250; opts.concurrency = 256; }
                }
            }
            // Compatibility no-op flags
            "--system-dns" | "--noninteractive" | "--privileged" | "--unprivileged"
            | "--webxml" | "--no-stylesheet" | "--send-eth" | "--send-ip" => {}
            _ if a.starts_with('-') => {
                return Err(format!("Opsi nmap tidak dikenal: '{}'", a));
            }
            _ => {
                opts.targets.push(a.to_string());
            }
        }
        i += 1;
    }

    if opts.targets.is_empty() && opts.random_targets == 0 {
        return Err("Target belum ditentukan. Contoh: mtr-rs nmap 1.1.1.1".into());
    }

    Ok(Some(opts))
}

pub fn run_nmap_cli(args: &[String]) -> i32 {
    let opts = match parse_nmap_args(args) {
        Ok(Some(o)) => o,
        Ok(None) => return 0,
        Err(e) => {
            eprintln!("mtr-rs nmap: {}", e);
            return 1;
        }
    };

    match run_nmap_scan(&opts, None, None, None) {
        Ok(rep) => {
            print!("{}", rep.formatted);
            0
        }
        Err(e) => {
            eprintln!("mtr-rs nmap: {}", e);
            1
        }
    }
}
