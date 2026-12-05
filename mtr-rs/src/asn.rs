use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct AsnInfo {
    pub asn: String,
    pub country: String,
    pub org: String,
}

#[derive(Clone)]
enum AsnEntry {
    Pending,
    Resolved(AsnInfo),
    Unknown,
}

#[derive(Clone)]
pub struct AsnCache {
    entries: Arc<Mutex<HashMap<IpAddr, AsnEntry>>>,
    tx: mpsc::Sender<IpAddr>,
}

impl AsnCache {
    pub fn new() -> Self {
        let entries: Arc<Mutex<HashMap<IpAddr, AsnEntry>>> = Arc::new(Mutex::new(HashMap::new()));
        let (tx, rx) = mpsc::channel::<IpAddr>();
        let entries_bg = Arc::clone(&entries);

        thread::spawn(move || {
            while let Ok(first_ip) = rx.recv() {
                // Batch IPs discovered close together into a single bulk WHOIS query
                let mut batch: Vec<IpAddr> = vec![first_ip];
                let mut seen: HashSet<IpAddr> = HashSet::new();
                seen.insert(first_ip);

                while let Ok(next_ip) = rx.recv_timeout(Duration::from_millis(40)) {
                    if seen.insert(next_ip) {
                        batch.push(next_ip);
                    }
                    if batch.len() >= 64 {
                        break;
                    }
                }

                let resolved = bulk_whois_cymru(&batch);
                if let Ok(mut map) = entries_bg.lock() {
                    for ip in batch {
                        match resolved.get(&ip) {
                            Some(info) => {
                                map.insert(ip, AsnEntry::Resolved(info.clone()));
                            }
                            None => {
                                map.insert(ip, AsnEntry::Unknown);
                            }
                        }
                    }
                }
            }
        });

        Self { entries, tx }
    }

    pub fn lookup(&self, ip: IpAddr) -> String {
        if is_non_global(ip) {
            return "AS???".to_string();
        }
        let mut map = match self.entries.lock() {
            Ok(m) => m,
            Err(_) => return "AS???".to_string(),
        };
        match map.get(&ip) {
            Some(AsnEntry::Resolved(info)) => info.asn.clone(),
            Some(AsnEntry::Pending) => "AS...".to_string(),
            Some(AsnEntry::Unknown) => "AS???".to_string(),
            None => {
                map.insert(ip, AsnEntry::Pending);
                let _ = self.tx.send(ip);
                "AS...".to_string()
            }
        }
    }

    pub fn lookup_geo_isp(&self, ip: IpAddr) -> String {
        if is_non_global(ip) {
            return "Local / Private".to_string();
        }
        let mut map = match self.entries.lock() {
            Ok(m) => m,
            Err(_) => return "-".to_string(),
        };
        match map.get(&ip) {
            Some(AsnEntry::Resolved(info)) => {
                let short_org: String = info.org.chars().take(24).collect();
                if !info.country.is_empty() && !short_org.is_empty() {
                    format!("{} • {}", info.country, short_org)
                } else if !short_org.is_empty() {
                    short_org
                } else if !info.country.is_empty() {
                    info.country.clone()
                } else {
                    "-".to_string()
                }
            }
            Some(AsnEntry::Pending) => "...".to_string(),
            Some(AsnEntry::Unknown) => "-".to_string(),
            None => {
                map.insert(ip, AsnEntry::Pending);
                let _ = self.tx.send(ip);
                "...".to_string()
            }
        }
    }

    pub fn has_pending(&self) -> bool {
        self.entries
            .lock()
            .map(|m| m.values().any(|v| matches!(v, AsnEntry::Pending)))
            .unwrap_or(false)
    }
}

fn is_non_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00 // Unique local fc00::/7
                || (seg0 & 0xffc0) == 0xfe80 // Link-local fe80::/10
        }
    }
}

/// Bulk IP-to-ASN + Country + ISP lookup via Team Cymru WHOIS (TCP port 43).
/// Works reliably for both IPv4 & IPv6 without being affected by UDP port 53 interception.
fn bulk_whois_cymru(ips: &[IpAddr]) -> HashMap<IpAddr, AsnInfo> {
    let mut results = HashMap::new();
    if ips.is_empty() {
        return results;
    }

    let addrs: Vec<_> = match ("whois.cymru.com", 43).to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(_) => return results,
    };

    let mut stream_opt = None;
    for addr in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
            stream_opt = Some(s);
            break;
        }
    }
    let mut stream = match stream_opt {
        Some(s) => s,
        None => return results,
    };

    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let mut req = String::from("begin\n");
    for ip in ips {
        req.push_str(&ip.to_string());
        req.push('\n');
    }
    req.push_str("end\n");

    if stream.write_all(req.as_bytes()).is_err() {
        return results;
    }
    let _ = stream.flush();

    let reader = BufReader::new(stream);
    for line in reader.lines().map_while(Result::ok) {
        // Format: "13335   | 1.1.1.1          | CLOUDFLARENET - Cloudflare, Inc., US"
        let mut parts = line.split('|');
        let asn_raw = match parts.next() {
            Some(s) => s.trim(),
            None => continue,
        };
        let ip_raw = match parts.next() {
            Some(s) => s.trim(),
            None => continue,
        };
        let name_raw = parts.next().map(|s| s.trim()).unwrap_or("");
        if let Ok(ip) = ip_raw.parse::<IpAddr>() {
            if !asn_raw.is_empty() && asn_raw.chars().all(|c| c.is_ascii_digit()) {
                let (org, country) = parse_cymru_org_cc(name_raw);
                results.insert(
                    ip,
                    AsnInfo {
                        asn: format!("AS{}", asn_raw),
                        country,
                        org,
                    },
                );
            }
        }
    }

    results
}

fn parse_cymru_org_cc(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (String::new(), String::new());
    }
    if let Some((left, right)) = trimmed.rsplit_once(',') {
        let cc = right.trim();
        if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_uppercase()) {
            let org = left
                .split_once(" - ")
                .map(|(_, r)| r.trim())
                .unwrap_or(left.trim());
            return (org.to_string(), cc.to_string());
        }
    }
    (trimmed.to_string(), String::new())
}
