use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::Local;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const ROOT_SERVERS: &[(&str, &str)] = &[
    ("a.root-servers.net.", "198.41.0.4"),
    ("b.root-servers.net.", "199.9.14.201"),
    ("c.root-servers.net.", "192.33.4.12"),
    ("d.root-servers.net.", "199.7.91.13"),
    ("f.root-servers.net.", "192.5.5.241"),
    ("k.root-servers.net.", "193.0.14.129"),
];

pub const ALL_RECORD_TYPES: &[&str] = &[
    "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "CAA", "NAPTR", "DS", "DNSKEY",
    "TLSA", "HTTPS", "HINFO", "SPF", "ANY",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsType(pub u16);

impl DnsType {
    pub const A: Self = Self(1);
    pub const NS: Self = Self(2);
    pub const CNAME: Self = Self(5);
    pub const SOA: Self = Self(6);
    pub const PTR: Self = Self(12);
    pub const HINFO: Self = Self(13);
    pub const MX: Self = Self(15);
    pub const TXT: Self = Self(16);
    pub const AAAA: Self = Self(28);
    pub const SRV: Self = Self(33);
    pub const NAPTR: Self = Self(35);
    pub const OPT: Self = Self(41);
    pub const DS: Self = Self(43);
    pub const RRSIG: Self = Self(46);
    pub const NSEC: Self = Self(47);
    pub const DNSKEY: Self = Self(48);
    pub const NSEC3: Self = Self(50);
    pub const TLSA: Self = Self(52);
    pub const SVCB: Self = Self(64);
    pub const HTTPS: Self = Self(65);
    pub const SPF: Self = Self(99);
    pub const AXFR: Self = Self(252);
    pub const ANY: Self = Self(255);
    pub const CAA: Self = Self(257);

    pub fn from_str_opt(s: &str) -> Option<Self> {
        let up = s.trim().to_ascii_uppercase();
        match up.as_str() {
            "A" => Some(Self::A),
            "NS" => Some(Self::NS),
            "CNAME" => Some(Self::CNAME),
            "SOA" => Some(Self::SOA),
            "PTR" => Some(Self::PTR),
            "HINFO" => Some(Self::HINFO),
            "MX" => Some(Self::MX),
            "TXT" => Some(Self::TXT),
            "AAAA" => Some(Self::AAAA),
            "SRV" => Some(Self::SRV),
            "NAPTR" => Some(Self::NAPTR),
            "OPT" => Some(Self::OPT),
            "DS" => Some(Self::DS),
            "RRSIG" => Some(Self::RRSIG),
            "NSEC" => Some(Self::NSEC),
            "DNSKEY" => Some(Self::DNSKEY),
            "NSEC3" => Some(Self::NSEC3),
            "TLSA" => Some(Self::TLSA),
            "SVCB" => Some(Self::SVCB),
            "HTTPS" => Some(Self::HTTPS),
            "SPF" => Some(Self::SPF),
            "AXFR" => Some(Self::AXFR),
            "ANY" | "*" => Some(Self::ANY),
            "CAA" => Some(Self::CAA),
            _ => up
                .strip_prefix("TYPE")
                .and_then(|n| n.parse::<u16>().ok())
                .map(Self),
        }
    }

    pub fn as_str(self) -> String {
        match self.0 {
            1 => "A".into(),
            2 => "NS".into(),
            5 => "CNAME".into(),
            6 => "SOA".into(),
            12 => "PTR".into(),
            13 => "HINFO".into(),
            15 => "MX".into(),
            16 => "TXT".into(),
            28 => "AAAA".into(),
            33 => "SRV".into(),
            35 => "NAPTR".into(),
            41 => "OPT".into(),
            43 => "DS".into(),
            46 => "RRSIG".into(),
            47 => "NSEC".into(),
            48 => "DNSKEY".into(),
            50 => "NSEC3".into(),
            52 => "TLSA".into(),
            64 => "SVCB".into(),
            65 => "HTTPS".into(),
            99 => "SPF".into(),
            252 => "AXFR".into(),
            255 => "ANY".into(),
            257 => "CAA".into(),
            n => format!("TYPE{}", n),
        }
    }
}

impl fmt::Display for DnsType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsClass(pub u16);

impl DnsClass {
    pub const IN: Self = Self(1);
    pub const CH: Self = Self(3);
    pub const HS: Self = Self(4);

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "IN" => Some(Self::IN),
            "CH" | "CHAOS" => Some(Self::CH),
            "HS" | "HESIOD" => Some(Self::HS),
            _ => None,
        }
    }

    pub fn as_str(self) -> String {
        match self.0 {
            1 => "IN".into(),
            3 => "CH".into(),
            4 => "HS".into(),
            n => format!("CLASS{}", n),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DigOptions {
    pub qname: String,
    pub qtype: DnsType,
    pub qclass: DnsClass,
    pub server: Option<String>,
    pub port: u16,
    pub bind_addr: Option<SocketAddr>,
    pub reverse_ip: Option<String>,
    // Query flags
    pub aaflag: bool,
    pub adflag: bool,
    pub cdflag: bool,
    pub raflag: bool,
    pub recurse: bool,
    pub tcflag: bool,
    pub zflag: bool,
    pub header_only: bool,
    pub qid: Option<u16>,
    pub opcode: u8,
    // EDNS0
    pub edns_enabled: bool,
    pub edns_version: u8,
    pub bufsize: u16,
    pub ednsflags: u16,
    pub dnssec: bool,
    pub nsid: bool,
    pub cookie: bool,
    pub expire: bool,
    pub keepalive: bool,
    pub subnet: Option<String>,
    pub padding: u16,
    pub ednsopts: Vec<(u16, Vec<u8>)>,
    // Transport & timing
    pub use_tcp: bool,
    pub ignore_tc: bool,
    pub fail_on_servfail: bool,
    pub usec: bool,
    pub timeout_secs: f64,
    pub tries: u32,
    pub force_v4: bool,
    pub force_v6: bool,
    // Modes
    pub trace: bool,
    pub nssearch: bool,
    pub dns64prefix: bool,
    pub search_domain: Option<String>,
    // Display options
    pub short: bool,
    pub identify: bool,
    pub multiline: bool,
    pub expandaaaa: bool,
    pub unknownformat: bool,
    pub yaml: bool,
    pub qr: bool,
    pub show_cmd: bool,
    pub show_comments: bool,
    pub show_question: bool,
    pub show_answer: bool,
    pub show_authority: bool,
    pub show_additional: bool,
    pub show_stats: bool,
    pub show_class: bool,
    pub show_ttlid: bool,
    pub ttlunits: bool,
    pub show_crypto: bool,
    pub split_width: usize,
}

impl Default for DigOptions {
    fn default() -> Self {
        Self {
            qname: ".".to_string(),
            qtype: DnsType::A,
            qclass: DnsClass::IN,
            server: None,
            port: 53,
            bind_addr: None,
            reverse_ip: None,
            aaflag: false,
            adflag: true,
            cdflag: false,
            raflag: false,
            recurse: true,
            tcflag: false,
            zflag: false,
            header_only: false,
            qid: None,
            opcode: 0,
            edns_enabled: true,
            edns_version: 0,
            bufsize: 4096,
            ednsflags: 0,
            dnssec: false,
            nsid: false,
            cookie: false,
            expire: false,
            keepalive: false,
            subnet: None,
            padding: 0,
            ednsopts: Vec::new(),
            use_tcp: false,
            ignore_tc: false,
            fail_on_servfail: false,
            usec: false,
            timeout_secs: 5.0,
            tries: 3,
            force_v4: false,
            force_v6: false,
            trace: false,
            nssearch: false,
            dns64prefix: false,
            search_domain: None,
            short: false,
            identify: false,
            multiline: false,
            expandaaaa: false,
            unknownformat: false,
            yaml: false,
            qr: false,
            show_cmd: true,
            show_comments: true,
            show_question: true,
            show_answer: true,
            show_authority: true,
            show_additional: true,
            show_stats: true,
            show_class: true,
            show_ttlid: true,
            ttlunits: false,
            show_crypto: true,
            split_width: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: DnsType,
    pub qclass: DnsClass,
}

#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: DnsType,
    pub rclass: DnsClass,
    pub ttl: u32,
    pub rdata: String,
    pub raw_rdata: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct EdnsInfo {
    pub version: u8,
    pub do_bit: bool,
    pub udp_size: u16,
    pub options_desc: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DnsMessage {
    pub id: u16,
    pub qr: bool,
    pub opcode: u8,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub ad: bool,
    pub cd: bool,
    pub rcode: u8,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
    pub authorities: Vec<DnsRecord>,
    pub additionals: Vec<DnsRecord>,
    pub edns: Option<EdnsInfo>,
    pub wire_size: usize,
}

#[derive(Debug, Clone)]
pub struct DigQueryResult {
    pub message: DnsMessage,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub server_label: String,
    pub transport: &'static str,
    pub query_time_us: u128,
    pub query_time_ms: u128,
    pub timestamp: String,
    pub sent_query_msg: Option<DnsMessage>,
}

#[derive(Debug, Clone)]
pub struct DigTraceStep {
    pub server_name: String,
    pub server_ip: IpAddr,
    pub query_time_ms: u128,
    pub wire_size: usize,
    pub records: Vec<DnsRecord>,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct DigExecution {
    pub options: DigOptions,
    pub result: Option<DigQueryResult>,
    pub trace_steps: Vec<DigTraceStep>,
    pub formatted: String,
}

pub fn rcode_name(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        16 => "BADVERS",
        23 => "BADCOOKIE",
        _ => "UNKNOWN",
    }
}

pub fn opcode_name(op: u8) -> &'static str {
    match op {
        0 => "QUERY",
        1 => "IQUERY",
        2 => "STATUS",
        4 => "NOTIFY",
        5 => "UPDATE",
        _ => "UNKNOWN",
    }
}

fn parse_opcode(s: &str) -> Option<u8> {
    match s.trim().to_ascii_uppercase().as_str() {
        "QUERY" => Some(0),
        "IQUERY" => Some(1),
        "STATUS" => Some(2),
        "NOTIFY" => Some(4),
        "UPDATE" => Some(5),
        other => other.parse::<u8>().ok().filter(|&n| n <= 15),
    }
}

pub fn reverse_ip_to_arpa(ip_str: &str) -> Result<String, String> {
    let ip: IpAddr = ip_str
        .trim()
        .parse()
        .map_err(|_| format!("Alamat IP tidak valid untuk -x: '{}'", ip_str))?;
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            Ok(format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0]))
        }
        IpAddr::V6(v6) => {
            let mut labels = Vec::with_capacity(34);
            for b in v6.octets().iter().rev() {
                labels.push(format!("{:x}", b & 0x0f));
                labels.push(format!("{:x}", (b >> 4) & 0x0f));
            }
            labels.push("ip6".to_string());
            labels.push("arpa".to_string());
            Ok(format!("{}.", labels.join(".")))
        }
    }
}

fn expand_ipv6(v6: Ipv6Addr) -> String {
    let segs = v6.segments();
    format!(
        "{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}",
        segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7]
    )
}

pub fn detect_system_dns() -> Vec<IpAddr> {
    let mut servers = Vec::new();

    #[cfg(unix)]
    {
        if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in content.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("nameserver") {
                    if let Some(tok) = rest.split_whitespace().next() {
                        if let Ok(ip) = tok.parse::<IpAddr>() {
                            if !servers.contains(&ip) {
                                servers.push(ip);
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    {
        if let Ok(out) = std::process::Command::new("ipconfig").arg("/all").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut in_dns = false;
            for line in text.lines() {
                if line.contains("DNS Servers") {
                    in_dns = true;
                    if let Some((_, rhs)) = line.split_once(':') {
                        if let Ok(ip) = rhs.trim().parse::<IpAddr>() {
                            if !servers.contains(&ip) {
                                servers.push(ip);
                            }
                        }
                    }
                } else if in_dns {
                    let trimmed = line.trim();
                    if line.starts_with(' ') && !trimmed.contains(':') {
                        let candidate = trimmed.split('%').next().unwrap_or(trimmed);
                        if let Ok(ip) = candidate.parse::<IpAddr>() {
                            if !servers.contains(&ip) {
                                servers.push(ip);
                            }
                        }
                    } else {
                        in_dns = false;
                    }
                }
            }
        }
    }

    if servers.is_empty() {
        servers.push(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        servers.push(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    }
    servers
}

fn resolve_server_ip(server: &str, force_v4: bool, force_v6: bool) -> Result<IpAddr, String> {
    let s = server.trim().trim_start_matches('@');
    if let Ok(ip) = s.parse::<IpAddr>() {
        if force_v4 && !ip.is_ipv4() {
            return Err(format!("DNS server '{}' adalah IPv6, tetapi -4 aktif", s));
        }
        if force_v6 && !ip.is_ipv6() {
            return Err(format!("DNS server '{}' adalah IPv4, tetapi -6 aktif", s));
        }
        return Ok(ip);
    }

    let addrs: Vec<IpAddr> = (s, 53)
        .to_socket_addrs()
        .map_err(|e| format!("Gagal resolve DNS server '{}': {}", s, e))?
        .map(|sa| sa.ip())
        .collect();

    if force_v4 {
        addrs
            .into_iter()
            .find(|ip| ip.is_ipv4())
            .ok_or_else(|| format!("Tidak ada IPv4 untuk DNS server '{}'", s))
    } else if force_v6 {
        addrs
            .into_iter()
            .find(|ip| ip.is_ipv6())
            .ok_or_else(|| format!("Tidak ada IPv6 untuk DNS server '{}'", s))
    } else {
        addrs
            .into_iter()
            .next()
            .ok_or_else(|| format!("DNS server '{}' tidak ditemukan", s))
    }
}

fn gen_tx_id() -> u16 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() ^ (d.as_secs() as u32))
        .unwrap_or(0x4242);
    ((nanos ^ (nanos >> 16)) & 0xFFFF) as u16
}

fn parse_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() % 2 != 0 {
        return Err(format!("Hex tidak valid (panjang ganjil): '{}'", hex));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let b = u8::from_str_radix(&clean[i..i + 2], 16)
            .map_err(|_| format!("Karakter hex tidak valid: '{}'", &clean[i..i + 2]))?;
        out.push(b);
    }
    Ok(out)
}

fn encode_ecs_option(subnet: &str) -> Result<Vec<u8>, String> {
    let (ip_part, prefix_opt) = match subnet.split_once('/') {
        Some((a, b)) => (a, Some(b.parse::<u8>().map_err(|_| format!("Prefix subnet tidak valid: '{}'", subnet))?)),
        None => (subnet, None),
    };
    let ip: IpAddr = ip_part
        .parse()
        .map_err(|_| format!("Alamat IP subnet tidak valid: '{}'", subnet))?;
    let mut out = Vec::new();
    match ip {
        IpAddr::V4(v4) => {
            let prefix = prefix_opt.unwrap_or(32).min(32);
            let nbytes = ((prefix as usize) + 7) / 8;
            out.extend_from_slice(&1u16.to_be_bytes()); // IPv4 family
            out.push(prefix);
            out.push(0); // scope prefix
            out.extend_from_slice(&v4.octets()[..nbytes]);
        }
        IpAddr::V6(v6) => {
            let prefix = prefix_opt.unwrap_or(128).min(128);
            let nbytes = ((prefix as usize) + 7) / 8;
            out.extend_from_slice(&2u16.to_be_bytes()); // IPv6 family
            out.push(prefix);
            out.push(0);
            out.extend_from_slice(&v6.octets()[..nbytes]);
        }
    }
    Ok(out)
}

fn encode_domain_name(name: &str, buf: &mut Vec<u8>) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed == "." {
        buf.push(0);
        return Ok(());
    }
    let clean = trimmed.trim_end_matches('.');
    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("Label domain tidak valid: '{}'", name));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    Ok(())
}

fn build_dns_query_opts(opts: &DigOptions, recurse_override: Option<bool>) -> Result<(u16, Vec<u8>), String> {
    let id = opts.qid.unwrap_or_else(gen_tx_id);
    let mut flags: u16 = ((opts.opcode as u16) & 0x0F) << 11;
    if opts.aaflag {
        flags |= 0x0400;
    }
    if opts.tcflag {
        flags |= 0x0200;
    }
    if recurse_override.unwrap_or(opts.recurse) {
        flags |= 0x0100;
    }
    if opts.raflag {
        flags |= 0x0080;
    }
    if opts.zflag {
        flags |= 0x0040;
    }
    if opts.adflag || opts.dnssec {
        flags |= 0x0020;
    }
    if opts.cdflag {
        flags |= 0x0010;
    }

    let qdcount: u16 = if opts.header_only { 0 } else { 1 };
    let arcount: u16 = if opts.edns_enabled { 1 } else { 0 };

    let mut pkt = Vec::with_capacity(96);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&flags.to_be_bytes());
    pkt.extend_from_slice(&qdcount.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&arcount.to_be_bytes());

    if !opts.header_only {
        encode_domain_name(&opts.qname, &mut pkt)?;
        pkt.extend_from_slice(&opts.qtype.0.to_be_bytes());
        pkt.extend_from_slice(&opts.qclass.0.to_be_bytes());
    }

    if opts.edns_enabled {
        let mut opt_rdata = Vec::new();
        if opts.nsid {
            // Option 3: NSID (empty)
            opt_rdata.extend_from_slice(&3u16.to_be_bytes());
            opt_rdata.extend_from_slice(&0u16.to_be_bytes());
        }
        if let Some(ref sub) = opts.subnet {
            let ecs = encode_ecs_option(sub)?;
            opt_rdata.extend_from_slice(&8u16.to_be_bytes());
            opt_rdata.extend_from_slice(&(ecs.len() as u16).to_be_bytes());
            opt_rdata.extend_from_slice(&ecs);
        }
        if opts.expire {
            opt_rdata.extend_from_slice(&9u16.to_be_bytes());
            opt_rdata.extend_from_slice(&0u16.to_be_bytes());
        }
        if opts.cookie {
            let t = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x0102030405060708);
            opt_rdata.extend_from_slice(&10u16.to_be_bytes());
            opt_rdata.extend_from_slice(&8u16.to_be_bytes());
            opt_rdata.extend_from_slice(&t.to_be_bytes());
        }
        if opts.keepalive {
            opt_rdata.extend_from_slice(&11u16.to_be_bytes());
            opt_rdata.extend_from_slice(&0u16.to_be_bytes());
        }
        for (code, val) in &opts.ednsopts {
            opt_rdata.extend_from_slice(&code.to_be_bytes());
            opt_rdata.extend_from_slice(&(val.len() as u16).to_be_bytes());
            opt_rdata.extend_from_slice(val);
        }
        if opts.padding > 0 {
            let block = opts.padding as usize;
            let cur_len = pkt.len() + 11 + opt_rdata.len() + 4;
            let rem = cur_len % block;
            let pad_len = if rem == 0 { 0 } else { block - rem };
            opt_rdata.extend_from_slice(&12u16.to_be_bytes());
            opt_rdata.extend_from_slice(&(pad_len as u16).to_be_bytes());
            opt_rdata.resize(opt_rdata.len() + pad_len, 0);
        }

        pkt.push(0); // root
        pkt.extend_from_slice(&DnsType::OPT.0.to_be_bytes());
        pkt.extend_from_slice(&opts.bufsize.to_be_bytes());
        pkt.push(0); // extended RCODE
        pkt.push(opts.edns_version);
        let mut edns_flags = opts.ednsflags;
        if opts.dnssec {
            edns_flags |= 0x8000;
        }
        pkt.extend_from_slice(&edns_flags.to_be_bytes());
        pkt.extend_from_slice(&(opt_rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&opt_rdata);
    }

    Ok((id, pkt))
}

fn read_u16(buf: &[u8], off: usize) -> Result<u16, String> {
    if off + 2 > buf.len() {
        return Err("Paket DNS terpotong (u16)".into());
    }
    Ok(u16::from_be_bytes([buf[off], buf[off + 1]]))
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32, String> {
    if off + 4 > buf.len() {
        return Err("Paket DNS terpotong (u32)".into());
    }
    Ok(u32::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

fn decode_name(buf: &[u8], start_off: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut off = start_off;
    let mut end_off = start_off;
    let mut jumped = false;
    let mut hops = 0usize;

    loop {
        if off >= buf.len() {
            return Err("Paket DNS terpotong saat membaca nama domain".into());
        }
        let len = buf[off];
        if len == 0 {
            if !jumped {
                end_off = off + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= buf.len() {
                return Err("Pointer kompresi DNS tidak lengkap".into());
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (buf[off + 1] as usize);
            if !jumped {
                end_off = off + 2;
                jumped = true;
            }
            hops += 1;
            if hops > 64 || ptr >= buf.len() {
                return Err("Pointer kompresi DNS tidak valid / loop".into());
            }
            off = ptr;
        } else if (len & 0xC0) == 0 {
            let l = len as usize;
            off += 1;
            if off + l > buf.len() {
                return Err("Label DNS melampaui panjang paket".into());
            }
            labels.push(String::from_utf8_lossy(&buf[off..off + l]).into_owned());
            off += l;
            if !jumped {
                end_off = off;
            }
        } else {
            return Err(format!("Byte label DNS tidak dikenal: 0x{:02x}", len));
        }
    }

    if labels.is_empty() {
        Ok((".".to_string(), end_off))
    } else {
        Ok((format!("{}.", labels.join(".")), end_off))
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02X}", b));
    }
    s
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn read_char_string(buf: &[u8], off: usize, end: usize) -> Result<(String, usize), String> {
    if off >= end {
        return Err("Character-string DNS terpotong".into());
    }
    let len = buf[off] as usize;
    let s_start = off + 1;
    let s_end = s_start + len;
    if s_end > end {
        return Err("Panjang character-string melampaui RDATA".into());
    }
    let text = String::from_utf8_lossy(&buf[s_start..s_end])
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    Ok((text, s_end))
}

fn decode_edns_options(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        let code = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + len > data.len() {
            break;
        }
        let val = &data[pos..pos + len];
        pos += len;
        match code {
            3 => {
                let ascii: String = val
                    .iter()
                    .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
                    .collect();
                out.push(format!("; NSID: {} (\"{}\")", hex_upper(val), ascii));
            }
            8 if val.len() >= 4 => {
                let fam = u16::from_be_bytes([val[0], val[1]]);
                let src = val[2];
                let scope = val[3];
                let ip_str = if fam == 1 {
                    let mut o = [0u8; 4];
                    let n = (val.len() - 4).min(4);
                    o[..n].copy_from_slice(&val[4..4 + n]);
                    Ipv4Addr::from(o).to_string()
                } else if fam == 2 {
                    let mut o = [0u8; 16];
                    let n = (val.len() - 4).min(16);
                    o[..n].copy_from_slice(&val[4..4 + n]);
                    Ipv6Addr::from(o).to_string()
                } else {
                    hex_upper(&val[4..])
                };
                out.push(format!("; CLIENT-SUBNET: {}/{}/{}", ip_str, src, scope));
            }
            9 if val.len() == 4 => {
                let sec = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                out.push(format!("; EXPIRE: {} seconds", sec));
            }
            10 => {
                out.push(format!("; COOKIE: {}", hex_upper(val)));
            }
            11 if val.len() == 2 => {
                let t = u16::from_be_bytes([val[0], val[1]]);
                out.push(format!("; TCP-KEEPALIVE: {} (100ms units)", t));
            }
            12 => {
                out.push(format!("; PADDING: {} bytes", val.len()));
            }
            _ => {
                out.push(format!("; OPT={}: {}", code, hex_upper(val)));
            }
        }
    }
    out
}

fn decode_rdata(
    buf: &[u8],
    rtype: DnsType,
    rdata_off: usize,
    rdlen: usize,
    expandaaaa: bool,
    show_crypto: bool,
) -> Result<String, String> {
    let end = rdata_off + rdlen;
    if end > buf.len() {
        return Err("RDATA melampaui panjang paket".into());
    }
    let data = &buf[rdata_off..end];

    match rtype {
        DnsType::A if rdlen == 4 => Ok(Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string()),
        DnsType::AAAA if rdlen == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(data);
            let v6 = Ipv6Addr::from(octets);
            Ok(if expandaaaa {
                expand_ipv6(v6)
            } else {
                v6.to_string()
            })
        }
        DnsType::CNAME | DnsType::NS | DnsType::PTR => {
            let (name, _) = decode_name(buf, rdata_off)?;
            Ok(name)
        }
        DnsType::MX if rdlen >= 3 => {
            let pref = read_u16(buf, rdata_off)?;
            let (exch, _) = decode_name(buf, rdata_off + 2)?;
            Ok(format!("{} {}", pref, exch))
        }
        DnsType::TXT | DnsType::SPF => {
            let mut parts = Vec::new();
            let mut pos = rdata_off;
            while pos < end {
                let (s, next) = read_char_string(buf, pos, end)?;
                parts.push(format!("\"{}\"", s));
                pos = next;
            }
            Ok(parts.join(" "))
        }
        DnsType::SOA => {
            let (mname, p1) = decode_name(buf, rdata_off)?;
            let (rname, p2) = decode_name(buf, p1)?;
            let serial = read_u32(buf, p2)?;
            let refresh = read_u32(buf, p2 + 4)?;
            let retry = read_u32(buf, p2 + 8)?;
            let expire = read_u32(buf, p2 + 12)?;
            let minimum = read_u32(buf, p2 + 16)?;
            Ok(format!(
                "{} {} {} {} {} {} {}",
                mname, rname, serial, refresh, retry, expire, minimum
            ))
        }
        DnsType::SRV if rdlen >= 7 => {
            let prio = read_u16(buf, rdata_off)?;
            let weight = read_u16(buf, rdata_off + 2)?;
            let port = read_u16(buf, rdata_off + 4)?;
            let (target, _) = decode_name(buf, rdata_off + 6)?;
            Ok(format!("{} {} {} {}", prio, weight, port, target))
        }
        DnsType::CAA if rdlen >= 2 => {
            let flags = data[0];
            let tag_len = data[1] as usize;
            if 2 + tag_len > rdlen {
                return Ok(format!("\\# {} {}", rdlen, hex_upper(data)));
            }
            let tag = String::from_utf8_lossy(&data[2..2 + tag_len]);
            let val = String::from_utf8_lossy(&data[2 + tag_len..]);
            Ok(format!("{} {} \"{}\"", flags, tag, val))
        }
        DnsType::DS if rdlen >= 4 => {
            let key_tag = read_u16(buf, rdata_off)?;
            let alg = data[2];
            let digest_type = data[3];
            let digest = if show_crypto {
                hex_upper(&data[4..])
            } else {
                "[omitted]".into()
            };
            Ok(format!("{} {} {} {}", key_tag, alg, digest_type, digest))
        }
        DnsType::DNSKEY if rdlen >= 4 => {
            let flags = read_u16(buf, rdata_off)?;
            let proto = data[2];
            let alg = data[3];
            let key_b64 = if show_crypto {
                base64_encode(&data[4..])
            } else {
                "[omitted]".into()
            };
            Ok(format!("{} {} {} {}", flags, proto, alg, key_b64))
        }
        DnsType::TLSA if rdlen >= 3 => {
            let usage = data[0];
            let selector = data[1];
            let mtype = data[2];
            let cert = if show_crypto {
                hex_upper(&data[3..])
            } else {
                "[omitted]".into()
            };
            Ok(format!("{} {} {} {}", usage, selector, mtype, cert))
        }
        DnsType::NAPTR if rdlen >= 5 => {
            let order = read_u16(buf, rdata_off)?;
            let pref = read_u16(buf, rdata_off + 2)?;
            let (flags, p1) = read_char_string(buf, rdata_off + 4, end)?;
            let (svc, p2) = read_char_string(buf, p1, end)?;
            let (regexp, p3) = read_char_string(buf, p2, end)?;
            let (repl, _) = decode_name(buf, p3)?;
            Ok(format!(
                "{} {} \"{}\" \"{}\" \"{}\" {}",
                order, pref, flags, svc, regexp, repl
            ))
        }
        DnsType::RRSIG if rdlen >= 18 => {
            let covered = DnsType(read_u16(buf, rdata_off)?);
            let alg = data[2];
            let labels = data[3];
            let orig_ttl = read_u32(buf, rdata_off + 4)?;
            let sig_exp = read_u32(buf, rdata_off + 8)?;
            let sig_inc = read_u32(buf, rdata_off + 12)?;
            let key_tag = read_u16(buf, rdata_off + 16)?;
            let (signer, sig_off) = decode_name(buf, rdata_off + 18)?;
            let sig_b64 = if !show_crypto {
                "[omitted]".into()
            } else if sig_off <= end {
                base64_encode(&buf[sig_off..end])
            } else {
                String::new()
            };
            Ok(format!(
                "{} {} {} {} {} {} {} {} {}",
                covered, alg, labels, orig_ttl, sig_exp, sig_inc, key_tag, signer, sig_b64
            ))
        }
        DnsType::HINFO if rdlen >= 2 => {
            let (cpu, p1) = read_char_string(buf, rdata_off, end)?;
            let (os, _) = read_char_string(buf, p1, end)?;
            Ok(format!("\"{}\" \"{}\"", cpu, os))
        }
        _ => Ok(format!("\\# {} {}", rdlen, hex_upper(data))),
    }
}

fn parse_dns_message(buf: &[u8], expandaaaa: bool, show_crypto: bool) -> Result<DnsMessage, String> {
    if buf.len() < 12 {
        return Err("Respons DNS terlalu pendek (< 12 byte)".into());
    }

    let id = read_u16(buf, 0)?;
    let flags = read_u16(buf, 2)?;
    let qdcount = read_u16(buf, 4)? as usize;
    let ancount = read_u16(buf, 6)? as usize;
    let nscount = read_u16(buf, 8)? as usize;
    let arcount = read_u16(buf, 10)? as usize;

    let qr = (flags & 0x8000) != 0;
    let opcode = ((flags >> 11) & 0x0F) as u8;
    let aa = (flags & 0x0400) != 0;
    let tc = (flags & 0x0200) != 0;
    let rd = (flags & 0x0100) != 0;
    let ra = (flags & 0x0080) != 0;
    let ad = (flags & 0x0020) != 0;
    let cd = (flags & 0x0010) != 0;
    let mut rcode = (flags & 0x000F) as u8;

    let mut off = 12usize;
    let mut questions = Vec::with_capacity(qdcount);
    for _ in 0..qdcount {
        let (name, next) = decode_name(buf, off)?;
        let qtype = DnsType(read_u16(buf, next)?);
        let qclass = DnsClass(read_u16(buf, next + 2)?);
        off = next + 4;
        questions.push(DnsQuestion {
            name,
            qtype,
            qclass,
        });
    }

    let mut parse_rrs =
        |count: usize, off: &mut usize, edns_out: &mut Option<EdnsInfo>| -> Result<Vec<DnsRecord>, String> {
            let mut recs = Vec::with_capacity(count);
            for _ in 0..count {
                let (name, next) = decode_name(buf, *off)?;
                let rtype = DnsType(read_u16(buf, next)?);
                let rclass = DnsClass(read_u16(buf, next + 2)?);
                let ttl = read_u32(buf, next + 4)?;
                let rdlen = read_u16(buf, next + 8)? as usize;
                let rdata_off = next + 10;
                *off = rdata_off + rdlen;

                if rtype == DnsType::OPT {
                    let ext_rcode = ((ttl >> 24) & 0xFF) as u8;
                    if ext_rcode != 0 {
                        rcode |= ext_rcode << 4;
                    }
                    let version = ((ttl >> 16) & 0xFF) as u8;
                    let do_bit = (ttl & 0x8000) != 0;
                    let opts_desc = if rdata_off + rdlen <= buf.len() {
                        decode_edns_options(&buf[rdata_off..rdata_off + rdlen])
                    } else {
                        Vec::new()
                    };
                    *edns_out = Some(EdnsInfo {
                        version,
                        do_bit,
                        udp_size: rclass.0,
                        options_desc: opts_desc,
                    });
                    continue;
                }

                let raw_rdata = if rdata_off + rdlen <= buf.len() {
                    buf[rdata_off..rdata_off + rdlen].to_vec()
                } else {
                    Vec::new()
                };
                let rdata = decode_rdata(buf, rtype, rdata_off, rdlen, expandaaaa, show_crypto)?;
                recs.push(DnsRecord {
                    name,
                    rtype,
                    rclass,
                    ttl,
                    rdata,
                    raw_rdata,
                });
            }
            Ok(recs)
        };

    let mut edns = None;
    let answers = parse_rrs(ancount, &mut off, &mut edns)?;
    let authorities = parse_rrs(nscount, &mut off, &mut edns)?;
    let additionals = parse_rrs(arcount, &mut off, &mut edns)?;

    Ok(DnsMessage {
        id,
        qr,
        opcode,
        aa,
        tc,
        rd,
        ra,
        ad,
        cd,
        rcode,
        questions,
        answers,
        authorities,
        additionals,
        edns,
        wire_size: buf.len(),
    })
}

fn send_udp(
    addr: SocketAddr,
    bind_override: Option<SocketAddr>,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let bind_addr = bind_override.unwrap_or_else(|| {
        if addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        }
    });
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("Gagal bind UDP {}: {}", bind_addr, e))?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| format!("Gagal set read timeout: {}", e))?;
    sock.set_write_timeout(Some(timeout))
        .map_err(|e| format!("Gagal set write timeout: {}", e))?;

    sock.send_to(query, addr)
        .map_err(|e| format!("Gagal mengirim query UDP ke {}: {}", addr, e))?;

    let mut resp = vec![0u8; 65535];
    let (n, _) = sock
        .recv_from(&mut resp)
        .map_err(|e| format!("Timeout / gagal menerima respons UDP dari {}: {}", addr, e))?;
    resp.truncate(n);
    Ok(resp)
}

fn send_tcp(addr: SocketAddr, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("Gagal koneksi TCP ke {}: {}", addr, e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let len_prefix = (query.len() as u16).to_be_bytes();
    stream
        .write_all(&len_prefix)
        .and_then(|_| stream.write_all(query))
        .map_err(|e| format!("Gagal mengirim query TCP ke {}: {}", addr, e))?;

    let mut hdr = [0u8; 2];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("Gagal membaca panjang respons TCP dari {}: {}", addr, e))?;
    let resp_len = u16::from_be_bytes(hdr) as usize;
    let mut resp = vec![0u8; resp_len];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("Gagal membaca payload TCP dari {}: {}", addr, e))?;
    Ok(resp)
}

fn query_once(
    server_ip: IpAddr,
    port: u16,
    server_label: &str,
    opts: &DigOptions,
    recurse_override: Option<bool>,
    timeout: Duration,
) -> Result<DigQueryResult, String> {
    let (tx_id, query) = build_dns_query_opts(opts, recurse_override)?;
    let sent_query_msg = if opts.qr {
        parse_dns_message(&query, opts.expandaaaa, opts.show_crypto).ok()
    } else {
        None
    };
    let addr = SocketAddr::new(server_ip, port);

    let mut last_err = String::new();
    for _ in 0..opts.tries.max(1) {
        let start = Instant::now();
        let res = if opts.use_tcp {
            send_tcp(addr, &query, timeout).map(|b| (b, "TCP"))
        } else {
            send_udp(addr, opts.bind_addr, &query, timeout).map(|b| (b, "UDP"))
        };

        match res {
            Ok((bytes, mut transport)) => {
                let mut msg = parse_dns_message(&bytes, opts.expandaaaa, opts.show_crypto)?;
                if msg.id != tx_id {
                    last_err = "Transaction ID DNS tidak cocok".into();
                    continue;
                }
                if !opts.use_tcp && !opts.ignore_tc && msg.tc {
                    if let Ok(tcp_bytes) = send_tcp(addr, &query, timeout) {
                        if let Ok(tcp_msg) = parse_dns_message(&tcp_bytes, opts.expandaaaa, opts.show_crypto) {
                            msg = tcp_msg;
                            transport = "TCP";
                        }
                    }
                }
                let elapsed = start.elapsed();
                return Ok(DigQueryResult {
                    message: msg,
                    server_ip,
                    server_port: port,
                    server_label: server_label.to_string(),
                    transport,
                    query_time_us: elapsed.as_micros(),
                    query_time_ms: elapsed.as_millis(),
                    timestamp: Local::now().format("%a %b %d %H:%M:%S %Z %Y").to_string(),
                    sent_query_msg,
                });
            }
            Err(e) => last_err = e,
        }
    }

    Err(if last_err.is_empty() {
        format!("Tidak ada respons dari DNS server {}", addr)
    } else {
        last_err
    })
}

fn format_ttl(ttl: u32, units: bool) -> String {
    if !units {
        return ttl.to_string();
    }
    let mut rem = ttl;
    let d = rem / 86400;
    rem %= 86400;
    let h = rem / 3600;
    rem %= 3600;
    let m = rem / 60;
    let s = rem % 60;
    let mut out = String::new();
    if d > 0 {
        out.push_str(&format!("{}d", d));
    }
    if h > 0 {
        out.push_str(&format!("{}h", h));
    }
    if m > 0 {
        out.push_str(&format!("{}m", m));
    }
    if s > 0 || out.is_empty() {
        out.push_str(&format!("{}s", s));
    }
    out
}

fn format_rdata_with_opts(r: &DnsRecord, opts: &DigOptions) -> String {
    if opts.unknownformat {
        return format!("\\# {} {}", r.raw_rdata.len(), hex_upper(&r.raw_rdata));
    }
    if opts.multiline && r.rtype == DnsType::SOA {
        let parts: Vec<&str> = r.rdata.split_whitespace().collect();
        if parts.len() == 7 {
            return format!(
                "{} {} (\n\t\t\t\t{} ; serial\n\t\t\t\t{} ; refresh\n\t\t\t\t{} ; retry\n\t\t\t\t{} ; expire\n\t\t\t\t{} ; minimum\n\t\t\t\t)",
                parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
            );
        }
    }
    if opts.split_width > 0 && r.rdata.len() > opts.split_width {
        let mut chunks = Vec::new();
        let bytes = r.rdata.as_bytes();
        for c in bytes.chunks(opts.split_width) {
            chunks.push(String::from_utf8_lossy(c).into_owned());
        }
        return chunks.join(" ");
    }
    r.rdata.clone()
}

fn format_rr_line_opts(r: &DnsRecord, opts: &DigOptions) -> String {
    let mut cols = vec![format!("{:<28}", r.name)];
    if opts.show_ttlid {
        cols.push(format!("{:<8}", format_ttl(r.ttl, opts.ttlunits)));
    }
    if opts.show_class {
        cols.push(format!("{:<4}", r.rclass.as_str()));
    }
    let tstr = if opts.unknownformat {
        format!("TYPE{}", r.rtype.0)
    } else {
        r.rtype.as_str()
    };
    cols.push(format!("{:<8}", tstr));
    cols.push(format_rdata_with_opts(r, opts));
    cols.join(" ")
}

fn format_flags(msg: &DnsMessage) -> String {
    let mut flag_parts = Vec::new();
    if msg.qr { flag_parts.push("qr"); }
    if msg.aa { flag_parts.push("aa"); }
    if msg.tc { flag_parts.push("tc"); }
    if msg.rd { flag_parts.push("rd"); }
    if msg.ra { flag_parts.push("ra"); }
    if msg.ad { flag_parts.push("ad"); }
    if msg.cd { flag_parts.push("cd"); }
    flag_parts.join(" ")
}

fn format_yaml_result(opts: &DigOptions, res: &DigQueryResult) -> String {
    let msg = &res.message;
    let mut out = String::new();
    out.push_str("-\n");
    out.push_str("  type: MESSAGE\n");
    out.push_str("  message:\n");
    out.push_str(&format!("    query_time: \"{}\"\n", res.timestamp));
    out.push_str(&format!("    response_address: \"{}\"\n", res.server_ip));
    out.push_str(&format!("    response_port: {}\n", res.server_port));
    out.push_str(&format!("    socket_protocol: {}\n", res.transport));
    out.push_str(&format!("    message_size: {}\n", msg.wire_size));
    out.push_str("    response_message_data:\n");
    out.push_str(&format!("      opcode: {}\n", opcode_name(msg.opcode)));
    out.push_str(&format!("      status: {}\n", rcode_name(msg.rcode)));
    out.push_str(&format!("      id: {}\n", msg.id));
    out.push_str(&format!("      flags: \"{}\"\n", format_flags(msg)));
    if !msg.questions.is_empty() {
        out.push_str("      QUESTION_SECTION:\n");
        for q in &msg.questions {
            out.push_str(&format!("        - \"{} {} {}\"\n", q.name, q.qclass.as_str(), q.qtype.as_str()));
        }
    }
    if !msg.answers.is_empty() {
        out.push_str("      ANSWER_SECTION:\n");
        for r in &msg.answers {
            out.push_str(&format!(
                "        - \"{} {} {} {} {}\"\n",
                r.name,
                format_ttl(r.ttl, opts.ttlunits),
                r.rclass.as_str(),
                r.rtype.as_str(),
                format_rdata_with_opts(r, opts).replace('"', "\\\"")
            ));
        }
    }
    if !msg.authorities.is_empty() {
        out.push_str("      AUTHORITY_SECTION:\n");
        for r in &msg.authorities {
            out.push_str(&format!(
                "        - \"{} {} {} {} {}\"\n",
                r.name,
                format_ttl(r.ttl, opts.ttlunits),
                r.rclass.as_str(),
                r.rtype.as_str(),
                format_rdata_with_opts(r, opts).replace('"', "\\\"")
            ));
        }
    }
    if !msg.additionals.is_empty() {
        out.push_str("      ADDITIONAL_SECTION:\n");
        for r in &msg.additionals {
            out.push_str(&format!(
                "        - \"{} {} {} {} {}\"\n",
                r.name,
                format_ttl(r.ttl, opts.ttlunits),
                r.rclass.as_str(),
                r.rtype.as_str(),
                format_rdata_with_opts(r, opts).replace('"', "\\\"")
            ));
        }
    }
    out
}

pub fn format_dig_result(opts: &DigOptions, res: &DigQueryResult) -> String {
    if opts.yaml {
        return format_yaml_result(opts, res);
    }

    let msg = &res.message;

    if opts.short {
        let mut lines = Vec::new();
        for a in &msg.answers {
            let rd = format_rdata_with_opts(a, opts);
            if opts.identify {
                lines.push(format!("{} from server {} in {} ms.", rd, res.server_ip, res.query_time_ms));
            } else {
                lines.push(rd);
            }
        }
        return lines.join("\n");
    }

    let mut out = String::new();

    if opts.show_cmd {
        out.push_str(&format!(
            "; <<>> mtr-rs dig {} <<>> {} {}\n",
            VERSION, opts.qname, opts.qtype
        ));
    }

    if let Some(ref qmsg) = res.sent_query_msg {
        out.push_str(";; Sending:\n");
        out.push_str(&format!(
            ";; ->>HEADER<<- opcode: {}, status: {}, id: {}\n",
            opcode_name(qmsg.opcode),
            rcode_name(qmsg.rcode),
            qmsg.id
        ));
        out.push_str(&format!(
            ";; flags: {}; QUERY: {}, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: {}\n\n",
            format_flags(qmsg),
            qmsg.questions.len(),
            if qmsg.edns.is_some() { 1 } else { 0 }
        ));
    }

    if opts.show_comments {
        out.push_str(";; Got answer:\n");
        out.push_str(&format!(
            ";; ->>HEADER<<- opcode: {}, status: {}, id: {}\n",
            opcode_name(msg.opcode),
            rcode_name(msg.rcode),
            msg.id
        ));
        out.push_str(&format!(
            ";; flags: {}; QUERY: {}, ANSWER: {}, AUTHORITY: {}, ADDITIONAL: {}\n",
            format_flags(msg),
            msg.questions.len(),
            msg.answers.len(),
            msg.authorities.len(),
            msg.additionals.len() + if msg.edns.is_some() { 1 } else { 0 }
        ));
        if msg.tc {
            out.push_str(";; WARNING: response was truncated.\n");
        }
        out.push('\n');

        if let Some(ref edns) = msg.edns {
            out.push_str(";; OPT PSEUDOSECTION:\n");
            out.push_str(&format!(
                "; EDNS: version: {}, flags:{}; udp: {}\n",
                edns.version,
                if edns.do_bit { " do" } else { "" },
                edns.udp_size
            ));
            for opt_line in &edns.options_desc {
                out.push_str(opt_line);
                out.push('\n');
            }
        }
    }

    if opts.show_question && !msg.questions.is_empty() {
        out.push_str(";; QUESTION SECTION:\n");
        for q in &msg.questions {
            out.push_str(&format!(
                ";{:<27} {:<4} {}\n",
                q.name,
                q.qclass.as_str(),
                q.qtype.as_str()
            ));
        }
        out.push('\n');
    }

    if opts.show_answer && !msg.answers.is_empty() {
        out.push_str(";; ANSWER SECTION:\n");
        for r in &msg.answers {
            out.push_str(&format_rr_line_opts(r, opts));
            out.push('\n');
        }
        out.push('\n');
    }

    if opts.show_authority && !msg.authorities.is_empty() {
        out.push_str(";; AUTHORITY SECTION:\n");
        for r in &msg.authorities {
            out.push_str(&format_rr_line_opts(r, opts));
            out.push('\n');
        }
        out.push('\n');
    }

    if opts.show_additional && !msg.additionals.is_empty() {
        out.push_str(";; ADDITIONAL SECTION:\n");
        for r in &msg.additionals {
            out.push_str(&format_rr_line_opts(r, opts));
            out.push('\n');
        }
        out.push('\n');
    }

    if opts.show_stats {
        if opts.usec {
            out.push_str(&format!(";; Query time: {} usec\n", res.query_time_us));
        } else {
            out.push_str(&format!(";; Query time: {} msec\n", res.query_time_ms));
        }
        out.push_str(&format!(
            ";; SERVER: {}#{}({}) ({})\n",
            res.server_ip, res.server_port, res.server_label, res.transport
        ));
        out.push_str(&format!(";; WHEN: {}\n", res.timestamp));
        out.push_str(&format!(";; MSG SIZE  rcvd: {}\n", msg.wire_size));
    }

    out
}

fn run_nssearch(opts: &DigOptions, timeout: Duration) -> Result<(Vec<DigTraceStep>, String), String> {
    let init_ip = match opts.server.as_deref() {
        Some(s) if !s.trim().is_empty() => resolve_server_ip(s, opts.force_v4, opts.force_v6)?,
        _ => detect_system_dns()[0],
    };

    let mut ns_opts = opts.clone();
    ns_opts.qtype = DnsType::NS;
    let ns_res = query_once(init_ip, opts.port, &init_ip.to_string(), &ns_opts, Some(true), timeout)?;

    let ns_hosts: Vec<String> = ns_res
        .message
        .answers
        .iter()
        .chain(ns_res.message.authorities.iter())
        .filter(|r| r.rtype == DnsType::NS)
        .map(|r| r.rdata.clone())
        .collect();

    if ns_hosts.is_empty() {
        return Err(format!("Tidak ditemukan record NS untuk '{}'", opts.qname));
    }

    let mut steps = Vec::new();
    let mut out = String::new();
    let mut soa_opts = opts.clone();
    soa_opts.qtype = DnsType::SOA;

    for ns in ns_hosts {
        let ns_clean = ns.trim_end_matches('.');
        if let Ok(ip) = resolve_server_ip(ns_clean, opts.force_v4, opts.force_v6) {
            if let Ok(r) = query_once(ip, opts.port, &ns, &soa_opts, Some(false), timeout) {
                for a in &r.message.answers {
                    out.push_str(&format!(
                        "SOA {} from server {} in {} ms.\n",
                        a.rdata, r.server_ip, r.query_time_ms
                    ));
                }
                steps.push(DigTraceStep {
                    server_name: ns,
                    server_ip: r.server_ip,
                    query_time_ms: r.query_time_ms,
                    wire_size: r.message.wire_size,
                    records: r.message.answers,
                    note: format!("SOA ({})", rcode_name(r.message.rcode)),
                });
            }
        }
    }
    Ok((steps, out))
}

fn run_trace(opts: &DigOptions, timeout: Duration) -> Result<(Vec<DigTraceStep>, String), String> {
    let mut steps = Vec::new();
    let mut out = String::new();
    out.push_str(&format!(
        "; <<>> mtr-rs dig {} <<>> {} {} +trace\n\n",
        VERSION, opts.qname, opts.qtype
    ));

    let init_ip = match opts.server.as_deref() {
        Some(s) if !s.trim().is_empty() => resolve_server_ip(s, opts.force_v4, opts.force_v6)?,
        _ => detect_system_dns()[0],
    };

    let mut current_ns_name = ROOT_SERVERS[0].0.to_string();
    let mut current_ns_ip: IpAddr = ROOT_SERVERS[0]
        .1
        .parse()
        .unwrap_or(IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4)));

    let mut root_opts = opts.clone();
    root_opts.qname = ".".into();
    root_opts.qtype = DnsType::NS;
    root_opts.qclass = DnsClass::IN;

    if let Ok(root_res) = query_once(init_ip, opts.port, &init_ip.to_string(), &root_opts, Some(true), timeout) {
        let recs = root_res.message.answers.clone();
        for r in &recs {
            out.push_str(&format_rr_line_opts(r, opts));
            out.push('\n');
        }
        out.push_str(&format!(
            ";; Received {} bytes from {}#{}({}) in {} ms\n\n",
            root_res.message.wire_size,
            root_res.server_ip,
            root_res.server_port,
            root_res.server_label,
            root_res.query_time_ms
        ));
        steps.push(DigTraceStep {
            server_name: root_res.server_label,
            server_ip: root_res.server_ip,
            query_time_ms: root_res.query_time_ms,
            wire_size: root_res.message.wire_size,
            records: recs,
            note: "Root NS".into(),
        });
    }

    for depth in 0..12 {
        let res = match query_once(current_ns_ip, 53, &current_ns_name, opts, Some(false), timeout) {
            Ok(r) => r,
            Err(e) => {
                if depth == 0 {
                    let mut fallback = None;
                    for &(rname, rip) in &ROOT_SERVERS[1..] {
                        if let Ok(ip) = rip.parse::<IpAddr>() {
                            if let Ok(r) = query_once(ip, 53, rname, opts, Some(false), timeout) {
                                fallback = Some(r);
                                break;
                            }
                        }
                    }
                    if let Some(r) = fallback {
                        r
                    } else {
                        return Err(e);
                    }
                } else {
                    return Err(e);
                }
            }
        };

        let msg = &res.message;
        let has_answer = !msg.answers.is_empty();
        let shown: Vec<DnsRecord> = if has_answer {
            msg.answers.clone()
        } else {
            msg.authorities.clone()
        };

        for r in &shown {
            out.push_str(&format_rr_line_opts(r, opts));
            out.push('\n');
        }
        out.push_str(&format!(
            ";; Received {} bytes from {}#53({}) in {} ms\n\n",
            msg.wire_size, res.server_ip, res.server_label, res.query_time_ms
        ));

        steps.push(DigTraceStep {
            server_name: res.server_label.clone(),
            server_ip: res.server_ip,
            query_time_ms: res.query_time_ms,
            wire_size: msg.wire_size,
            records: shown,
            note: if has_answer {
                "Authoritative Answer".into()
            } else {
                format!("Referral ({})", rcode_name(msg.rcode))
            },
        });

        if has_answer || msg.aa || msg.rcode != 0 {
            break;
        }

        let next_ns = msg
            .authorities
            .iter()
            .find(|r| r.rtype == DnsType::NS)
            .map(|r| r.rdata.clone());
        let Some(ns_host) = next_ns else { break };

        let glue_ip = msg
            .additionals
            .iter()
            .filter(|r| {
                r.name.eq_ignore_ascii_case(&ns_host)
                    && ((r.rtype == DnsType::A && !opts.force_v6)
                        || (r.rtype == DnsType::AAAA && !opts.force_v4))
            })
            .find_map(|r| r.rdata.parse::<IpAddr>().ok());

        let next_ip = if let Some(ip) = glue_ip {
            ip
        } else {
            match resolve_server_ip(ns_host.trim_end_matches('.'), opts.force_v4, opts.force_v6) {
                Ok(ip) => ip,
                Err(_) => break,
            }
        };

        current_ns_name = ns_host;
        current_ns_ip = next_ip;
    }

    Ok((steps, out))
}

pub fn execute_dig(mut opts: DigOptions) -> Result<DigExecution, String> {
    if opts.dns64prefix {
        opts.qname = "ipv4only.arpa.".to_string();
        opts.qtype = DnsType::AAAA;
    } else if let Some(ref ip_str) = opts.reverse_ip {
        opts.qname = reverse_ip_to_arpa(ip_str)?;
        opts.qtype = DnsType::PTR;
    } else if opts.qname.trim().is_empty() {
        opts.qname = ".".to_string();
    } else if let Some(ref dom) = opts.search_domain {
        if !opts.qname.contains('.') && !dom.is_empty() {
            opts.qname = format!("{}.{}", opts.qname, dom.trim_matches('.'));
        }
    }

    let timeout = Duration::from_secs_f64(opts.timeout_secs.clamp(0.5, 30.0));

    if opts.trace {
        opts.dnssec = true;
        let (trace_steps, formatted) = run_trace(&opts, timeout)?;
        return Ok(DigExecution {
            options: opts,
            result: None,
            trace_steps,
            formatted,
        });
    }

    if opts.nssearch {
        let (trace_steps, formatted) = run_nssearch(&opts, timeout)?;
        return Ok(DigExecution {
            options: opts,
            result: None,
            trace_steps,
            formatted,
        });
    }

    let servers: Vec<(IpAddr, String)> = match opts.server.as_deref() {
        Some(s) if !s.trim().is_empty() => {
            let label = s.trim().trim_start_matches('@').to_string();
            let ip = resolve_server_ip(&label, opts.force_v4, opts.force_v6)?;
            vec![(ip, label)]
        }
        _ => {
            let list: Vec<(IpAddr, String)> = detect_system_dns()
                .into_iter()
                .filter(|ip| {
                    if opts.force_v4 {
                        ip.is_ipv4()
                    } else if opts.force_v6 {
                        ip.is_ipv6()
                    } else {
                        true
                    }
                })
                .map(|ip| (ip, ip.to_string()))
                .collect();
            if list.is_empty() {
                vec![(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "1.1.1.1".into())]
            } else {
                list
            }
        }
    };

    let mut last_err = String::new();
    for (idx, (server_ip, server_label)) in servers.iter().enumerate() {
        match query_once(*server_ip, opts.port, server_label, &opts, None, timeout) {
            Ok(res) => {
                if !opts.fail_on_servfail && res.message.rcode == 2 && idx + 1 < servers.len() {
                    continue;
                }
                let formatted = format_dig_result(&opts, &res);
                return Ok(DigExecution {
                    options: opts,
                    result: Some(res),
                    trace_steps: Vec::new(),
                    formatted,
                });
            }
            Err(e) => last_err = e,
        }
    }

    Err(last_err)
}

pub fn print_dig_help() {
    println!("Usage:  mtr-rs dig [@global-server] [domain] [q-type] [q-class] {{q-opt}}");
    println!("            {{global-d-opt}} host [@local-server] {{local-d-opt}}");
    println!("            [ host [@local-server] {{local-d-opt}} [...]]");
    println!("Where:  domain    is in the Domain Name System");
    println!("        q-class   is one of (in,hs,ch,...) [default: in]");
    println!("        q-type    is one of (a,aaaa,any,caa,cname,dnskey,ds,hinfo,https,mx,naptr,ns,ptr,soa,spf,srv,tlsa,txt,...) [default: a]");
    println!("        q-opt     is one of:");
    println!("                 -4                  (use IPv4 query transport only)");
    println!("                 -6                  (use IPv6 query transport only)");
    println!("                 -b address[#port]   (bind to source address/port)");
    println!("                 -c class            (specify query class)");
    println!("                 -f filename         (batch mode)");
    println!("                 -p port             (specify port number)");
    println!("                 -q name             (specify query name)");
    println!("                 -r                  (do not read ~/.digrc)");
    println!("                 -t type             (specify query type)");
    println!("                 -u                  (display times in usec instead of msec)");
    println!("                 -x dot-notation     (shortcut for reverse lookups)");
    println!("        d-opt     is of the form +keyword[=value], where keyword is:");
    println!("                 +[no]aaflag         (Set AA flag in query (+[no]aaonly))");
    println!("                 +[no]additional     (Control display of additional section)");
    println!("                 +[no]adflag         (Set AD flag in query [default on])");
    println!("                 +[no]all            (Set or clear all display flags)");
    println!("                 +[no]answer         (Control display of answer section)");
    println!("                 +[no]authority      (Control display of authority section)");
    println!("                 +bufsize[=###]      (Set EDNS0 Max UDP packet size [4096])");
    println!("                 +[no]cdflag         (Set checking disabled flag in query)");
    println!("                 +[no]class          (Control display of class in records)");
    println!("                 +[no]cmd            (Control display of command line)");
    println!("                 +[no]comments       (Control display of header/section comments)");
    println!("                 +[no]cookie         (Add a COOKIE option to the request)");
    println!("                 +[no]crypto         (Control display of cryptographic fields)");
    println!("                 +[no]dns64prefix    (Get DNS64 prefixes from ipv4only.arpa)");
    println!("                 +[no]dnssec         (Request DNSSEC records)");
    println!("                 +domain=###         (Set default domainname)");
    println!("                 +[no]edns[=###]     (Set EDNS version [0])");
    println!("                 +ednsflags=###      (Set undefined EDNS flag bits)");
    println!("                 +ednsopt=###[:hex]  (Send specified EDNS option)");
    println!("                 +noednsopt          (Clear list of +ednsopt options)");
    println!("                 +[no]expandaaaa     (Expand AAAA records)");
    println!("                 +[no]expire         (Request time to expire)");
    println!("                 +[no]fail           (Don't try next server on SERVFAIL)");
    println!("                 +[no]header-only    (Send query without a question section)");
    println!("                 +[no]identify       (ID responders in short answers)");
    println!("                 +[no]ignore         (Don't revert to TCP for TC responses)");
    println!("                 +[no]keepalive      (Request EDNS TCP keepalive)");
    println!("                 +[no]multiline      (Print records in an expanded format)");
    println!("                 +[no]nsid           (Request Name Server ID)");
    println!("                 +[no]nssearch       (Search all authoritative nameservers)");
    println!("                 +opcode=###         (Set the opcode of the request)");
    println!("                 +padding=###        (Set padding block size [0])");
    println!("                 +qid=###            (Specify the query ID)");
    println!("                 +[no]qr             (Print question before sending)");
    println!("                 +[no]question       (Control display of question section)");
    println!("                 +[no]raflag         (Set RA flag in query)");
    println!("                 +[no]rdflag         (Recursive mode (+[no]recurse))");
    println!("                 +[no]recurse        (Recursive mode (+[no]rdflag))");
    println!("                 +retry=###          (Set number of UDP retries [2])");
    println!("                 +[no]short          (Display nothing except short answers)");
    println!("                 +[no]split=##       (Split long RDATA fields into chunks)");
    println!("                 +[no]stats          (Control display of statistics)");
    println!("                 +subnet=addr[/len]  (Set edns-client-subnet option)");
    println!("                 +[no]tcflag         (Set TC flag in query)");
    println!("                 +[no]tcp            (TCP mode (+[no]vc))");
    println!("                 +timeout=###        (Set query timeout [5], alias +time=###)");
    println!("                 +[no]trace          (Trace delegation down from root)");
    println!("                 +tries=###          (Set number of UDP attempts [3])");
    println!("                 +[no]ttlid          (Control display of TTLs in records)");
    println!("                 +[no]ttlunits       (Display TTLs in human-readable units)");
    println!("                 +[no]unknownformat  (Print RDATA in RFC 3597 unknown format)");
    println!("                 +[no]vc             (TCP mode (+[no]tcp))");
    println!("                 +[no]yaml           (Present the results as YAML)");
    println!("                 +[no]zflag          (Set Z flag in query)");
    println!("        -h                           (print help and exit)");
    println!("        -v                           (print version and exit)");
}

fn parse_bind_addr(s: &str) -> Result<SocketAddr, String> {
    let (ip_s, port) = match s.split_once('#') {
        Some((a, p)) => (
            a,
            p.parse::<u16>()
                .map_err(|_| format!("Port bind tidak valid pada -b: '{}'", s))?,
        ),
        None => (s, 0),
    };
    let ip: IpAddr = ip_s
        .parse()
        .map_err(|_| format!("Alamat bind tidak valid pada -b: '{}'", s))?;
    Ok(SocketAddr::new(ip, port))
}

fn apply_plus_option(opts: &mut DigOptions, raw: &str) -> Result<(), String> {
    let flag = raw.trim_start_matches('+').to_ascii_lowercase();
    if let Some(v) = flag.strip_prefix("time=").or_else(|| flag.strip_prefix("timeout=")) {
        opts.timeout_secs = v
            .parse::<f64>()
            .map_err(|_| format!("Nilai +timeout tidak valid: '{}'", v))?;
    } else if let Some(v) = flag.strip_prefix("tries=") {
        opts.tries = v
            .parse::<u32>()
            .map_err(|_| format!("Nilai +tries tidak valid: '{}'", v))?;
    } else if let Some(v) = flag.strip_prefix("retry=") {
        let r = v
            .parse::<u32>()
            .map_err(|_| format!("Nilai +retry tidak valid: '{}'", v))?;
        opts.tries = r.saturating_add(1);
    } else if let Some(v) = flag.strip_prefix("bufsize=") {
        opts.bufsize = v
            .parse::<u16>()
            .map_err(|_| format!("Nilai +bufsize tidak valid: '{}'", v))?;
        opts.edns_enabled = true;
    } else if let Some(v) = flag.strip_prefix("edns=") {
        opts.edns_version = v
            .parse::<u8>()
            .map_err(|_| format!("Nilai +edns tidak valid: '{}'", v))?;
        opts.edns_enabled = true;
    } else if let Some(v) = flag.strip_prefix("ednsflags=") {
        opts.ednsflags = if let Some(hex) = v.strip_prefix("0x") {
            u16::from_str_radix(hex, 16)
        } else {
            v.parse::<u16>()
        }
        .map_err(|_| format!("Nilai +ednsflags tidak valid: '{}'", v))?;
        opts.edns_enabled = true;
    } else if let Some(v) = flag.strip_prefix("ednsopt=") {
        let (code_s, hex_opt) = match v.split_once(':') {
            Some((a, b)) => (a, Some(b)),
            None => (v, None),
        };
        let code = code_s
            .parse::<u16>()
            .map_err(|_| format!("Kode +ednsopt tidak valid: '{}'", v))?;
        let data = match hex_opt {
            Some(h) if !h.is_empty() => parse_hex_bytes(h)?,
            _ => Vec::new(),
        };
        opts.ednsopts.push((code, data));
        opts.edns_enabled = true;
    } else if let Some(v) = flag.strip_prefix("subnet=") {
        opts.subnet = Some(v.to_string());
        opts.edns_enabled = true;
    } else if let Some(v) = flag.strip_prefix("padding=") {
        opts.padding = v
            .parse::<u16>()
            .map_err(|_| format!("Nilai +padding tidak valid: '{}'", v))?;
        opts.edns_enabled = true;
    } else if let Some(v) = flag.strip_prefix("qid=") {
        opts.qid = Some(
            v.parse::<u16>()
                .map_err(|_| format!("Nilai +qid tidak valid: '{}'", v))?,
        );
    } else if let Some(v) = flag.strip_prefix("opcode=") {
        opts.opcode = parse_opcode(v)
            .ok_or_else(|| format!("Nilai +opcode tidak valid: '{}'", v))?;
    } else if let Some(v) = flag.strip_prefix("domain=") {
        opts.search_domain = Some(v.to_string());
    } else if let Some(v) = flag.strip_prefix("split=") {
        opts.split_width = v
            .parse::<usize>()
            .map_err(|_| format!("Nilai +split tidak valid: '{}'", v))?;
    } else {
        match flag.as_str() {
            "aaflag" | "aaonly" => opts.aaflag = true,
            "noaaflag" | "noaaonly" => opts.aaflag = false,
            "adflag" | "ad" => opts.adflag = true,
            "noadflag" | "noad" => opts.adflag = false,
            "cdflag" | "cd" => opts.cdflag = true,
            "nocdflag" | "nocd" => opts.cdflag = false,
            "raflag" => opts.raflag = true,
            "noraflag" => opts.raflag = false,
            "rdflag" | "recurse" => opts.recurse = true,
            "nordflag" | "norecurse" => opts.recurse = false,
            "tcflag" => opts.tcflag = true,
            "notcflag" => opts.tcflag = false,
            "zflag" => opts.zflag = true,
            "nozflag" => opts.zflag = false,
            "header-only" => opts.header_only = true,
            "noheader-only" => opts.header_only = false,
            "edns" => opts.edns_enabled = true,
            "noedns" => opts.edns_enabled = false,
            "noednsopt" => opts.ednsopts.clear(),
            "bufsize" => {
                opts.bufsize = 4096;
                opts.edns_enabled = true;
            }
            "dnssec" => {
                opts.dnssec = true;
                opts.edns_enabled = true;
            }
            "nodnssec" => opts.dnssec = false,
            "nsid" => {
                opts.nsid = true;
                opts.edns_enabled = true;
            }
            "nonsid" => opts.nsid = false,
            "cookie" => {
                opts.cookie = true;
                opts.edns_enabled = true;
            }
            "nocookie" => opts.cookie = false,
            "expire" => {
                opts.expire = true;
                opts.edns_enabled = true;
            }
            "noexpire" => opts.expire = false,
            "keepalive" => {
                opts.keepalive = true;
                opts.edns_enabled = true;
            }
            "nokeepalive" => opts.keepalive = false,
            "tcp" | "vc" => opts.use_tcp = true,
            "notcp" | "novc" => opts.use_tcp = false,
            "ignore" => opts.ignore_tc = true,
            "noignore" => opts.ignore_tc = false,
            "fail" => opts.fail_on_servfail = true,
            "nofail" => opts.fail_on_servfail = false,
            "trace" => opts.trace = true,
            "notrace" => opts.trace = false,
            "nssearch" => opts.nssearch = true,
            "nonssearch" => opts.nssearch = false,
            "dns64prefix" => opts.dns64prefix = true,
            "nodns64prefix" => opts.dns64prefix = false,
            "short" => opts.short = true,
            "noshort" => opts.short = false,
            "identify" => opts.identify = true,
            "noidentify" => opts.identify = false,
            "multiline" => opts.multiline = true,
            "nomultiline" => opts.multiline = false,
            "expandaaaa" => opts.expandaaaa = true,
            "noexpandaaaa" => opts.expandaaaa = false,
            "unknownformat" => opts.unknownformat = true,
            "nounknownformat" => opts.unknownformat = false,
            "yaml" => opts.yaml = true,
            "noyaml" => opts.yaml = false,
            "qr" => opts.qr = true,
            "noqr" => opts.qr = false,
            "cmd" => opts.show_cmd = true,
            "nocmd" => opts.show_cmd = false,
            "comments" => opts.show_comments = true,
            "nocomments" => opts.show_comments = false,
            "question" => opts.show_question = true,
            "noquestion" => opts.show_question = false,
            "answer" => opts.show_answer = true,
            "noanswer" => opts.show_answer = false,
            "authority" => opts.show_authority = true,
            "noauthority" => opts.show_authority = false,
            "additional" => opts.show_additional = true,
            "noadditional" => opts.show_additional = false,
            "stats" => opts.show_stats = true,
            "nostats" => opts.show_stats = false,
            "class" => opts.show_class = true,
            "noclass" => opts.show_class = false,
            "ttlid" => opts.show_ttlid = true,
            "nottlid" => opts.show_ttlid = false,
            "ttlunits" => opts.ttlunits = true,
            "nottlunits" => opts.ttlunits = false,
            "crypto" => opts.show_crypto = true,
            "nocrypto" => opts.show_crypto = false,
            "nosplit" => opts.split_width = 0,
            "noall" => {
                opts.show_cmd = false;
                opts.show_comments = false;
                opts.show_question = false;
                opts.show_answer = false;
                opts.show_authority = false;
                opts.show_additional = false;
                opts.show_stats = false;
            }
            "all" => {
                opts.show_cmd = true;
                opts.show_comments = true;
                opts.show_question = true;
                opts.show_answer = true;
                opts.show_authority = true;
                opts.show_additional = true;
                opts.show_stats = true;
            }
            // Gracefully accepted no-op compatibility flags from BIND9 dig
            "search" | "nosearch" | "defname" | "nodefname" | "showsearch" | "noshowsearch"
            | "rrcomments" | "norrcomments" | "besteffort" | "nobesteffort" | "idn" | "noidn"
            | "ednsnegotiation" | "noednsnegotiation" | "badcookie" | "nobadcookie"
            | "showbadcookie" | "noshowbadcookie" | "showbadvers" | "noshowbadvers"
            | "keepopen" | "nokeepopen" | "onesoa" | "noonesoa" | "coflag" | "nocoflag" => {}
            _ => return Err(format!("Opsi dig tidak dikenal: '+{}'", flag)),
        }
    }
    Ok(())
}

fn load_digrc_tokens() -> Vec<String> {
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"));
    if let Ok(h) = home {
        let p = std::path::PathBuf::from(h).join(".digrc");
        if let Ok(content) = std::fs::read_to_string(p) {
            return content.split_whitespace().map(|s| s.to_string()).collect();
        }
    }
    Vec::new()
}

pub fn parse_dig_queries(args: &[String]) -> Result<Option<Vec<DigOptions>>, String> {
    let skip_digrc = args.iter().any(|a| a == "-r");
    let mut combined = Vec::new();
    if !skip_digrc {
        combined.extend(load_digrc_tokens());
    }
    combined.extend(args.iter().cloned());

    // Handle -h / --help / -v / -f early
    for a in &combined {
        if a == "-h" || a == "--help" {
            print_dig_help();
            return Ok(None);
        }
        if a == "-v" {
            println!("mtr-rs dig {}", VERSION);
            return Ok(None);
        }
    }

    if combined.is_empty() {
        return Ok(Some(vec![DigOptions {
            qname: ".".to_string(),
            qtype: DnsType::NS,
            ..Default::default()
        }]));
    }

    // Batch mode (-f filename)
    if let Some(pos) = combined.iter().position(|a| a == "-f") {
        let fname = combined
            .get(pos + 1)
            .ok_or("Opsi -f membutuhkan nama file")?;
        let content = std::fs::read_to_string(fname)
            .map_err(|e| format!("Gagal membaca batch file '{}': {}", fname, e))?;
        let mut base_args = combined.clone();
        base_args.drain(pos..=pos + 1);
        let mut all_queries = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let mut line_args = base_args.clone();
            line_args.extend(trimmed.split_whitespace().map(|s| s.to_string()));
            if let Some(mut qs) = parse_dig_queries_no_batch(&line_args)? {
                all_queries.append(&mut qs);
            }
        }
        return Ok(Some(all_queries));
    }

    parse_dig_queries_no_batch(&combined)
}

fn parse_dig_queries_no_batch(args: &[String]) -> Result<Option<Vec<DigOptions>>, String> {
    let mut global = DigOptions::default();
    let mut queries: Vec<DigOptions> = Vec::new();
    let mut cur: Option<DigOptions> = None;
    let mut cur_type_set = false;
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i].as_str();
        let target_opts = cur.as_mut().unwrap_or(&mut global);

        match a {
            "-r" => {}
            "-4" => target_opts.force_v4 = true,
            "-6" => target_opts.force_v6 = true,
            "-u" => target_opts.usec = true,
            "-b" => {
                i += 1;
                let v = args.get(i).ok_or("Opsi -b membutuhkan address[#port]")?;
                target_opts.bind_addr = Some(parse_bind_addr(v)?);
            }
            "-p" => {
                i += 1;
                let p = args.get(i).ok_or("Opsi -p membutuhkan nomor port")?;
                target_opts.port = p
                    .parse::<u16>()
                    .map_err(|_| format!("Port tidak valid: '{}'", p))?;
            }
            "-q" => {
                i += 1;
                let name = args.get(i).ok_or("Opsi -q membutuhkan nama domain")?;
                if let Some(prev) = cur.take() {
                    queries.push(prev);
                }
                let mut q = global.clone();
                q.qname = name.clone();
                cur = Some(q);
                cur_type_set = false;
            }
            "-x" => {
                i += 1;
                let ip = args.get(i).ok_or("Opsi -x membutuhkan alamat IP")?;
                if let Some(prev) = cur.take() {
                    queries.push(prev);
                }
                let mut q = global.clone();
                q.reverse_ip = Some(ip.clone());
                cur = Some(q);
                cur_type_set = true;
            }
            "-t" => {
                i += 1;
                let t = args.get(i).ok_or("Opsi -t membutuhkan tipe record")?;
                let dt = DnsType::from_str_opt(t)
                    .ok_or_else(|| format!("Tipe record DNS tidak dikenal: '{}'", t))?;
                if let Some(ref mut c) = cur {
                    c.qtype = dt;
                    cur_type_set = true;
                } else {
                    global.qtype = dt;
                }
            }
            "-c" => {
                i += 1;
                let c_str = args.get(i).ok_or("Opsi -c membutuhkan kelas DNS")?;
                let dc = DnsClass::from_str_opt(c_str)
                    .ok_or_else(|| format!("Kelas DNS tidak dikenal: '{}'", c_str))?;
                if let Some(ref mut c) = cur {
                    c.qclass = dc;
                } else {
                    global.qclass = dc;
                }
            }
            _ if a.starts_with('@') => {
                target_opts.server = Some(a.trim_start_matches('@').to_string());
            }
            _ if a.starts_with('+') => {
                apply_plus_option(target_opts, a)?;
            }
            _ => {
                if let Some(ref mut c) = cur {
                    if !cur_type_set {
                        if let Some(dt) = DnsType::from_str_opt(a) {
                            c.qtype = dt;
                            cur_type_set = true;
                            i += 1;
                            continue;
                        }
                    }
                    if let Some(dc) = DnsClass::from_str_opt(a) {
                        c.qclass = dc;
                        i += 1;
                        continue;
                    }
                    // Start a new host query!
                    let prev = cur.take().unwrap();
                    queries.push(prev);
                    let mut next_q = global.clone();
                    next_q.qname = a.to_string();
                    cur = Some(next_q);
                    cur_type_set = false;
                } else {
                    let mut q = global.clone();
                    q.qname = a.to_string();
                    cur = Some(q);
                    cur_type_set = false;
                }
            }
        }
        i += 1;
    }

    if let Some(last) = cur {
        queries.push(last);
    }

    if queries.is_empty() {
        let mut q = global;
        if !q.dns64prefix && q.reverse_ip.is_none() {
            q.qname = ".".to_string();
            q.qtype = DnsType::NS;
        }
        queries.push(q);
    }

    Ok(Some(queries))
}

pub fn run_dig_cli(args: &[String]) -> i32 {
    let queries = match parse_dig_queries(args) {
        Ok(Some(qs)) => qs,
        Ok(None) => return 0,
        Err(e) => {
            eprintln!("mtr-rs dig: {}", e);
            return 1;
        }
    };

    let mut exit_code = 0;
    for (idx, opts) in queries.into_iter().enumerate() {
        if idx > 0 {
            println!();
        }
        match execute_dig(opts) {
            Ok(exec) => {
                if !exec.formatted.is_empty() {
                    print!("{}", exec.formatted);
                    if !exec.formatted.ends_with('\n') {
                        println!();
                    }
                }
            }
            Err(e) => {
                eprintln!(";; connection timed out / error: {}", e);
                exit_code = 1;
            }
        }
    }
    exit_code
}
