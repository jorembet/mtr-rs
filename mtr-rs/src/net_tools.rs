use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use chrono::{NaiveDate, NaiveDateTime, Utc};

// ============================================================================
// 1. SSL / TLS Analyzer (Pure Rust TLS Handshake + X.509 ASN.1 DER Parser)
// ============================================================================

#[derive(Debug, Clone)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
    pub days_remaining: Option<i64>,
    pub sans: Vec<String>,
    pub sig_alg: String,
    pub pubkey_alg: String,
}

#[derive(Debug, Clone)]
pub struct TlsAnalysis {
    pub host: String,
    pub port: u16,
    pub ip: String,
    pub negotiated_version: String,
    pub cipher_suite: String,
    pub alpn: Option<String>,
    pub handshake_ms: f64,
    pub certs: Vec<CertInfo>,
    pub formatted: String,
}

fn tls_version_name(v: u16) -> &'static str {
    match v {
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => "Unknown",
    }
}

fn cipher_suite_name(c: u16) -> String {
    match c {
        0x1301 => "TLS_AES_128_GCM_SHA256".into(),
        0x1302 => "TLS_AES_256_GCM_SHA384".into(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".into(),
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into(),
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".into(),
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".into(),
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".into(),
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".into(),
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256".into(),
        0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384".into(),
        0xc013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA".into(),
        0xc014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA".into(),
        0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA".into(),
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA".into(),
        other => format!("0x{:04X}", other),
    }
}

fn build_client_hello(host: &str, offer_tls13: bool) -> Vec<u8> {
    let mut body = Vec::with_capacity(256);
    body.extend_from_slice(&[0x03, 0x03]); // client_version = TLS 1.2
    // 32-byte random
    for i in 0u8..32 {
        body.push(i.wrapping_mul(37).wrapping_add(0x5A));
    }
    body.push(0); // session_id len = 0

    let mut ciphers: Vec<u16> = Vec::new();
    if offer_tls13 {
        ciphers.extend_from_slice(&[0x1301, 0x1302, 0x1303]);
    }
    ciphers.extend_from_slice(&[
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f,
        0x0035,
    ]);
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods = [null]

    let mut exts = Vec::new();
    // 1. SNI (0x0000) if host is not an IP
    if host.parse::<IpAddr>().is_err() && !host.is_empty() {
        let hb = host.as_bytes();
        let list_len = (hb.len() + 3) as u16;
        let ext_len = list_len + 2;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
        exts.extend_from_slice(hb);
    }
    // 2. supported_groups (0x000a): x25519, secp256r1, secp384r1
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);
    // 3. ec_point_formats (0x000b): uncompressed
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // 4. signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x12, 0x00, 0x10, 0x04, 0x03, 0x05, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08,
        0x06, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01,
    ]);
    // 5. ALPN (0x0010): h2, http/1.1
    exts.extend_from_slice(&[
        0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/',
        b'1', b'.', b'1',
    ]);
    // 6. supported_versions (0x002b)
    if offer_tls13 {
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
        // key_share (0x0033) dummy x25519 32-byte key so TLS 1.3 servers reply with ServerHello
        exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
        for i in 1u8..=32 {
            exts.push(i.wrapping_mul(19));
        }
    } else {
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x03]);
    }

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header (type = 1 ClientHello, 3-byte len)
    let hs_len = body.len();
    let mut hs = Vec::with_capacity(hs_len + 4);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xFF) as u8);
    hs.push(((hs_len >> 8) & 0xFF) as u8);
    hs.push((hs_len & 0xFF) as u8);
    hs.extend_from_slice(&body);

    // TLS Record header (type = 22 Handshake, version = 0x0301, 2-byte len)
    let mut rec = Vec::with_capacity(hs.len() + 5);
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

struct RawHandshake {
    version: u16,
    cipher: u16,
    alpn: Option<String>,
    raw_certs: Vec<Vec<u8>>,
    handshake_ms: f64,
}

fn do_tls_probe(addr: std::net::SocketAddr, host: &str, offer_tls13: bool) -> Result<RawHandshake, String> {
    let timeout = Duration::from_secs(4);
    let start = Instant::now();
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("Gagal koneksi TCP ke {}: {}", addr, e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let ch = build_client_hello(host, offer_tls13);
    stream
        .write_all(&ch)
        .map_err(|e| format!("Gagal mengirim TLS ClientHello: {}", e))?;

    let mut hs_buf = Vec::new();
    let mut hdr = [0u8; 5];
    let mut records_read = 0;

    while records_read < 16 {
        if stream.read_exact(&mut hdr).is_err() {
            break;
        }
        let rec_type = hdr[0];
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rec_len > 65535 {
            break;
        }
        let mut payload = vec![0u8; rec_len];
        if stream.read_exact(&mut payload).is_err() {
            break;
        }
        records_read += 1;

        if rec_type == 0x15 && payload.len() >= 2 {
            // TLS Alert
            return Err(format!("Server mengembalikan TLS Alert (level={}, desc={})", payload[0], payload[1]));
        }
        if rec_type == 0x16 {
            hs_buf.extend_from_slice(&payload);
            // Stop once we have ServerHelloDone (0x0e) or if TLS 1.3 encrypted extensions follow
            if offer_tls13 && hs_buf.len() >= 40 {
                break;
            }
            if contains_server_hello_done(&hs_buf) {
                break;
            }
        } else if rec_type == 0x17 || rec_type == 0x14 {
            // Encrypted / ChangeCipherSpec in TLS 1.3 -> we already got ServerHello
            break;
        }
    }

    let handshake_ms = start.elapsed().as_secs_f64() * 1000.0;
    parse_handshake_messages(&hs_buf, handshake_ms)
}

fn contains_server_hello_done(buf: &[u8]) -> bool {
    let mut off = 0usize;
    while off + 4 <= buf.len() {
        let msg_type = buf[off];
        let len = ((buf[off + 1] as usize) << 16)
            | ((buf[off + 2] as usize) << 8)
            | (buf[off + 3] as usize);
        if msg_type == 0x0e {
            return true;
        }
        if off + 4 + len > buf.len() {
            break;
        }
        off += 4 + len;
    }
    false
}

fn parse_handshake_messages(buf: &[u8], handshake_ms: f64) -> Result<RawHandshake, String> {
    let mut version = 0u16;
    let mut cipher = 0u16;
    let mut alpn = None;
    let mut raw_certs = Vec::new();

    let mut off = 0usize;
    while off + 4 <= buf.len() {
        let msg_type = buf[off];
        let len = ((buf[off + 1] as usize) << 16)
            | ((buf[off + 2] as usize) << 8)
            | (buf[off + 3] as usize);
        off += 4;
        if off + len > buf.len() {
            break;
        }
        let body = &buf[off..off + len];
        off += len;

        match msg_type {
            0x02 if body.len() >= 38 => {
                // ServerHello
                version = u16::from_be_bytes([body[0], body[1]]);
                let sid_len = body[34] as usize;
                let c_off = 35 + sid_len;
                if c_off + 3 <= body.len() {
                    cipher = u16::from_be_bytes([body[c_off], body[c_off + 1]]);
                    let ext_start = c_off + 3;
                    if ext_start + 2 <= body.len() {
                        let ext_len = u16::from_be_bytes([body[ext_start], body[ext_start + 1]]) as usize;
                        let mut epos = ext_start + 2;
                        let eend = (epos + ext_len).min(body.len());
                        while epos + 4 <= eend {
                            let etype = u16::from_be_bytes([body[epos], body[epos + 1]]);
                            let elen = u16::from_be_bytes([body[epos + 2], body[epos + 3]]) as usize;
                            epos += 4;
                            if epos + elen > eend {
                                break;
                            }
                            let edata = &body[epos..epos + elen];
                            if etype == 0x002b && elen == 2 {
                                version = u16::from_be_bytes([edata[0], edata[1]]);
                            } else if etype == 0x0010 && elen >= 3 {
                                let plen = edata[2] as usize;
                                if 3 + plen <= elen {
                                    alpn = Some(String::from_utf8_lossy(&edata[3..3 + plen]).into_owned());
                                }
                            }
                            epos += elen;
                        }
                    }
                }
            }
            0x0b if body.len() >= 3 => {
                // Certificate (TLS 1.2)
                let total = ((body[0] as usize) << 16)
                    | ((body[1] as usize) << 8)
                    | (body[2] as usize);
                let mut cpos = 3usize;
                let cend = (3 + total).min(body.len());
                while cpos + 3 <= cend {
                    let clen = ((body[cpos] as usize) << 16)
                        | ((body[cpos + 1] as usize) << 8)
                        | (body[cpos + 2] as usize);
                    cpos += 3;
                    if cpos + clen > cend {
                        break;
                    }
                    raw_certs.push(body[cpos..cpos + clen].to_vec());
                    cpos += clen;
                }
            }
            _ => {}
        }
    }

    if version == 0 {
        return Err("Server tidak merespons dengan TLS ServerHello yang valid".into());
    }
    Ok(RawHandshake {
        version,
        cipher,
        alpn,
        raw_certs,
        handshake_ms,
    })
}

// --- Minimal ASN.1 DER reader for X.509 Certificates ---

fn read_der_tlv(buf: &[u8], off: usize) -> Option<(u8, &[u8], usize)> {
    if off + 2 > buf.len() {
        return None;
    }
    let tag = buf[off];
    let b1 = buf[off + 1];
    let (len, val_start) = if (b1 & 0x80) == 0 {
        (b1 as usize, off + 2)
    } else {
        let nbytes = (b1 & 0x7F) as usize;
        if nbytes == 0 || nbytes > 4 || off + 2 + nbytes > buf.len() {
            return None;
        }
        let mut l = 0usize;
        for i in 0..nbytes {
            l = (l << 8) | (buf[off + 2 + i] as usize);
        }
        (l, off + 2 + nbytes)
    };
    if val_start + len > buf.len() {
        return None;
    }
    Some((tag, &buf[val_start..val_start + len], val_start + len))
}

fn decode_oid(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut parts = vec![(bytes[0] / 40) as u64, (bytes[0] % 40) as u64];
    let mut val = 0u64;
    for &b in &bytes[1..] {
        val = (val << 7) | ((b & 0x7F) as u64);
        if (b & 0x80) == 0 {
            parts.push(val);
            val = 0;
        }
    }
    parts.into_iter().map(|n| n.to_string()).collect::<Vec<_>>().join(".")
}

fn oid_friendly(oid: &str) -> &str {
    match oid {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.113549.1.1.11" => "SHA256withRSA",
        "1.2.840.113549.1.1.12" => "SHA384withRSA",
        "1.2.840.113549.1.1.13" => "SHA512withRSA",
        "1.2.840.10045.2.1" => "ECDSA",
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
        "1.3.101.112" => "Ed25519",
        _ => oid,
    }
}

fn parse_x509_name(seq: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut off = 0;
    while let Some((tag, set_val, next)) = read_der_tlv(seq, off) {
        off = next;
        if tag != 0x31 {
            continue;
        }
        if let Some((0x30, attr_seq, _)) = read_der_tlv(set_val, 0) {
            if let Some((0x06, oid_b, n1)) = read_der_tlv(attr_seq, 0) {
                if let Some((_, val_b, _)) = read_der_tlv(attr_seq, n1) {
                    let oid = decode_oid(oid_b);
                    let key = oid_friendly(&oid);
                    let val = String::from_utf8_lossy(val_b).into_owned();
                    parts.push(format!("{}={}", key, val));
                }
            }
        }
    }
    parts.join(", ")
}

fn parse_x509_time(tag: u8, bytes: &[u8]) -> (String, Option<NaiveDateTime>) {
    let s = String::from_utf8_lossy(bytes).into_owned();
    let dt = if tag == 0x17 && s.len() >= 12 {
        // UTCTime: YYMMDDHHMMSSZ
        let yy: i32 = s[0..2].parse().unwrap_or(0);
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        let mo: u32 = s[2..4].parse().unwrap_or(1);
        let da: u32 = s[4..6].parse().unwrap_or(1);
        let hh: u32 = s[6..8].parse().unwrap_or(0);
        let mi: u32 = s[8..10].parse().unwrap_or(0);
        let ss: u32 = s[10..12].parse().unwrap_or(0);
        NaiveDate::from_ymd_opt(year, mo, da).and_then(|d| d.and_hms_opt(hh, mi, ss))
    } else if tag == 0x18 && s.len() >= 14 {
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        let year: i32 = s[0..4].parse().unwrap_or(2000);
        let mo: u32 = s[4..6].parse().unwrap_or(1);
        let da: u32 = s[6..8].parse().unwrap_or(1);
        let hh: u32 = s[8..10].parse().unwrap_or(0);
        let mi: u32 = s[10..12].parse().unwrap_or(0);
        let ss: u32 = s[12..14].parse().unwrap_or(0);
        NaiveDate::from_ymd_opt(year, mo, da).and_then(|d| d.and_hms_opt(hh, mi, ss))
    } else {
        None
    };
    let pretty = dt
        .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or(s);
    (pretty, dt)
}

fn parse_sans(ext_val: &[u8]) -> Vec<String> {
    let mut sans = Vec::new();
    if let Some((0x30, seq, _)) = read_der_tlv(ext_val, 0) {
        let mut off = 0;
        while let Some((tag, val, next)) = read_der_tlv(seq, off) {
            off = next;
            if tag == 0x82 {
                sans.push(format!("DNS:{}", String::from_utf8_lossy(val)));
            } else if tag == 0x87 && val.len() == 4 {
                sans.push(format!("IP:{}", Ipv4Addr::new(val[0], val[1], val[2], val[3])));
            } else if tag == 0x87 && val.len() == 16 {
                let mut o = [0u8; 16];
                o.copy_from_slice(val);
                sans.push(format!("IP:{}", Ipv6Addr::from(o)));
            }
        }
    }
    sans
}

fn parse_x509_cert(der: &[u8]) -> Option<CertInfo> {
    let (0x30, cert_seq, _) = read_der_tlv(der, 0)? else {
        return None;
    };
    let (0x30, tbs, _) = read_der_tlv(cert_seq, 0)? else {
        return None;
    };

    let mut off = 0usize;
    // Optional [0] version
    if let Some((0xA0, _, next)) = read_der_tlv(tbs, off) {
        off = next;
    }
    // SerialNumber (INTEGER 0x02)
    let (_, serial_b, n1) = read_der_tlv(tbs, off)?;
    let serial_hex: String = serial_b
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":");
    off = n1;

    // Signature Algorithm (SEQUENCE)
    let (_, sig_seq, n2) = read_der_tlv(tbs, off)?;
    let sig_alg = read_der_tlv(sig_seq, 0)
        .filter(|(t, _, _)| *t == 0x06)
        .map(|(_, b, _)| oid_friendly(&decode_oid(b)).to_string())
        .unwrap_or_else(|| "Unknown".into());
    off = n2;

    // Issuer (SEQUENCE)
    let (_, issuer_seq, n3) = read_der_tlv(tbs, off)?;
    let issuer = parse_x509_name(issuer_seq);
    off = n3;

    // Validity (SEQUENCE of 2 times)
    let (_, val_seq, n4) = read_der_tlv(tbs, off)?;
    let (t1, b1, vn1) = read_der_tlv(val_seq, 0)?;
    let (t2, b2, _) = read_der_tlv(val_seq, vn1)?;
    let (not_before, _) = parse_x509_time(t1, b1);
    let (not_after, dt_after) = parse_x509_time(t2, b2);
    let days_remaining = dt_after.map(|d| (d - Utc::now().naive_utc()).num_days());
    off = n4;

    // Subject (SEQUENCE)
    let (_, subj_seq, n5) = read_der_tlv(tbs, off)?;
    let subject = parse_x509_name(subj_seq);
    off = n5;

    // SubjectPublicKeyInfo (SEQUENCE)
    let (_, spki_seq, n6) = read_der_tlv(tbs, off)?;
    let pubkey_alg = read_der_tlv(spki_seq, 0)
        .and_then(|(_, alg_seq, _)| read_der_tlv(alg_seq, 0))
        .filter(|(t, _, _)| *t == 0x06)
        .map(|(_, b, _)| oid_friendly(&decode_oid(b)).to_string())
        .unwrap_or_else(|| "Unknown".into());
    off = n6;

    // Scan remaining fields for [3] Extensions -> SAN (2.5.29.17)
    let mut sans = Vec::new();
    while let Some((tag, val, next)) = read_der_tlv(tbs, off) {
        off = next;
        if tag == 0xA3 {
            if let Some((0x30, exts_seq, _)) = read_der_tlv(val, 0) {
                let mut eoff = 0;
                while let Some((0x30, ext_item, enext)) = read_der_tlv(exts_seq, eoff) {
                    eoff = enext;
                    if let Some((0x06, oid_b, o_next)) = read_der_tlv(ext_item, 0) {
                        if decode_oid(oid_b) == "2.5.29.17" {
                            // Skip optional BOOLEAN critical
                            let mut voff = o_next;
                            if let Some((0x01, _, bnext)) = read_der_tlv(ext_item, voff) {
                                voff = bnext;
                            }
                            if let Some((0x04, octets, _)) = read_der_tlv(ext_item, voff) {
                                sans = parse_sans(octets);
                            }
                        }
                    }
                }
            }
        }
    }

    Some(CertInfo {
        subject,
        issuer,
        serial_hex,
        not_before,
        not_after,
        days_remaining,
        sans,
        sig_alg,
        pubkey_alg,
    })
}

pub fn analyze_tls(host_raw: &str, port: u16) -> Result<TlsAnalysis, String> {
    let host = host_raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    if host.is_empty() {
        return Err("Host tidak boleh kosong".into());
    }

    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("Gagal resolve '{}': {}", host, e))?
        .next()
        .ok_or_else(|| format!("Tidak ditemukan IP untuk '{}'", host))?;

    // 1. Primary probe offering TLS 1.3 + TLS 1.2
    let primary = do_tls_probe(addr, &host, true)?;
    let mut raw_certs = primary.raw_certs;

    // 2. If server negotiated TLS 1.3 (certs encrypted), do a quick TLS 1.2 probe to extract plaintext X.509 chain
    if raw_certs.is_empty() {
        if let Ok(tls12) = do_tls_probe(addr, &host, false) {
            raw_certs = tls12.raw_certs;
        }
    }

    let certs: Vec<CertInfo> = raw_certs.iter().filter_map(|c| parse_x509_cert(c)).collect();
    let ver_str = tls_version_name(primary.version).to_string();
    let cipher_str = cipher_suite_name(primary.cipher);

    let mut out = String::new();
    out.push_str(&format!("=== SSL/TLS Analysis: {}:{} ({}) ===\n", host, port, addr.ip()));
    out.push_str(&format!("Protocol      : {}\n", ver_str));
    out.push_str(&format!("Cipher Suite  : {}\n", cipher_str));
    if let Some(ref a) = primary.alpn {
        out.push_str(&format!("ALPN          : {}\n", a));
    }
    out.push_str(&format!("Handshake RTT : {:.1} ms\n", primary.handshake_ms));
    out.push_str(&format!("Certificates  : {} dalam chain\n", certs.len()));

    for (i, c) in certs.iter().enumerate() {
        let role = if i == 0 { "Leaf Certificate" } else { "Intermediate / CA" };
        out.push_str(&format!("\n--- [{}] {} ---\n", i + 1, role));
        out.push_str(&format!("Subject       : {}\n", c.subject));
        out.push_str(&format!("Issuer        : {}\n", c.issuer));
        out.push_str(&format!("Valid From    : {}\n", c.not_before));
        let status = match c.days_remaining {
            Some(d) if d < 0 => format!("EXPIRED ({} hari lalu)", -d),
            Some(d) if d <= 30 => format!("EXPIRING SOON ({} hari lagi)", d),
            Some(d) => format!("VALID ({} hari lagi)", d),
            None => "Unknown".into(),
        };
        out.push_str(&format!("Valid Until   : {} [{}]\n", c.not_after, status));
        out.push_str(&format!("Public Key    : {}  |  Signature: {}\n", c.pubkey_alg, c.sig_alg));
        out.push_str(&format!("Serial        : {}\n", c.serial_hex));
        if !c.sans.is_empty() {
            out.push_str(&format!("SANs ({})      : {}\n", c.sans.len(), c.sans.join(", ")));
        }
    }

    Ok(TlsAnalysis {
        host,
        port,
        ip: addr.ip().to_string(),
        negotiated_version: ver_str,
        cipher_suite: cipher_str,
        alpn: primary.alpn,
        handshake_ms: primary.handshake_ms,
        certs,
        formatted: out,
    })
}

// ============================================================================
// 2. Routing Table by Interfaces (Linux & Windows)
// ============================================================================

#[derive(Debug, Clone)]
pub struct RouteEntry {
    pub interface: String,
    pub family: &'static str,
    pub destination: String,
    pub gateway: String,
    pub netmask: String,
    pub metric: String,
    pub flags: String,
}

#[derive(Debug, Clone)]
pub struct RoutingTable {
    pub by_interface: BTreeMap<String, Vec<RouteEntry>>,
    pub formatted: String,
}

#[cfg(target_os = "linux")]
fn hex_le_to_ipv4(hex: &str) -> String {
    if let Ok(v) = u32::from_str_radix(hex.trim(), 16) {
        Ipv4Addr::from(v.to_le_bytes()).to_string()
    } else {
        hex.to_string()
    }
}

#[cfg(target_os = "linux")]
fn decode_route_flags(flags: u32) -> String {
    let mut s = String::new();
    if flags & 0x0001 != 0 { s.push('U'); }
    if flags & 0x0002 != 0 { s.push('G'); }
    if flags & 0x0004 != 0 { s.push('H'); }
    if flags & 0x0008 != 0 { s.push('R'); }
    if flags & 0x0010 != 0 { s.push('D'); }
    if flags & 0x0020 != 0 { s.push('M'); }
    s
}

pub fn get_routing_table() -> RoutingTable {
    let mut by_interface: BTreeMap<String, Vec<RouteEntry>> = BTreeMap::new();

    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
            for line in content.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 8 {
                    let iface = cols[0].to_string();
                    let dest = hex_le_to_ipv4(cols[1]);
                    let gw = hex_le_to_ipv4(cols[2]);
                    let flags = u32::from_str_radix(cols[3], 16)
                        .map(decode_route_flags)
                        .unwrap_or_else(|_| cols[3].to_string());
                    let metric = cols[6].to_string();
                    let mask = hex_le_to_ipv4(cols[7]);
                    by_interface.entry(iface.clone()).or_default().push(RouteEntry {
                        interface: iface,
                        family: "IPv4",
                        destination: if dest == "0.0.0.0" && mask == "0.0.0.0" {
                            "default (0.0.0.0)".into()
                        } else {
                            dest
                        },
                        gateway: if gw == "0.0.0.0" { "on-link".into() } else { gw },
                        netmask: mask,
                        metric,
                        flags,
                    });
                }
            }
        }
        // IPv6 routes via `ip -6 route show`
        if let Ok(out) = std::process::Command::new("ip")
            .args(["-6", "route", "show"])
            .output()
        {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let toks: Vec<&str> = line.split_whitespace().collect();
                    if toks.is_empty() {
                        continue;
                    }
                    let dest = toks[0].to_string();
                    let mut gw = "on-link".to_string();
                    let mut iface = "unknown".to_string();
                    let mut metric = "-".to_string();
                    let mut i = 1;
                    while i + 1 < toks.len() {
                        match toks[i] {
                            "via" => { gw = toks[i + 1].to_string(); i += 2; }
                            "dev" => { iface = toks[i + 1].to_string(); i += 2; }
                            "metric" => { metric = toks[i + 1].to_string(); i += 2; }
                            _ => i += 1,
                        }
                    }
                    by_interface.entry(iface.clone()).or_default().push(RouteEntry {
                        interface: iface,
                        family: "IPv6",
                        destination: dest,
                        gateway: gw,
                        netmask: "-".into(),
                        metric,
                        flags: "U".into(),
                    });
                }
            }
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(out) = std::process::Command::new("route")
            .arg("print")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut in_v4 = false;
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with("Network Destination") {
                    in_v4 = true;
                    continue;
                }
                if t.starts_with("===") || t.starts_with("Persistent Routes") {
                    in_v4 = false;
                    continue;
                }
                if in_v4 {
                    let cols: Vec<&str> = t.split_whitespace().collect();
                    if cols.len() >= 5 && cols[0].parse::<Ipv4Addr>().is_ok() {
                        let iface = cols[3].to_string();
                        by_interface.entry(iface.clone()).or_default().push(RouteEntry {
                            interface: iface,
                            family: "IPv4",
                            destination: cols[0].to_string(),
                            netmask: cols[1].to_string(),
                            gateway: cols[2].to_string(),
                            metric: cols[4].to_string(),
                            flags: "U".into(),
                        });
                    }
                }
            }
        }
    }

    let mut formatted = String::from("=== Routing Table by Interface ===\n");
    for (iface, routes) in &by_interface {
        formatted.push_str(&format!("\n[Interface: {}] ({} routes)\n", iface, routes.len()));
        formatted.push_str(&format!(
            "  {:<5} {:<26} {:<24} {:<16} {:<7} {}\n",
            "FAM", "DESTINATION", "GATEWAY", "NETMASK", "METRIC", "FLAGS"
        ));
        for r in routes {
            formatted.push_str(&format!(
                "  {:<5} {:<26} {:<24} {:<16} {:<7} {}\n",
                r.family, r.destination, r.gateway, r.netmask, r.metric, r.flags
            ));
        }
    }

    RoutingTable {
        by_interface,
        formatted,
    }
}

// ============================================================================
// 3. WHOIS Client (RFC 3912 TCP:43 with automatic IANA & Registrar referrals)
// ============================================================================

#[derive(Debug, Clone)]
pub struct WhoisResult {
    pub query: String,
    pub servers_queried: Vec<String>,
    pub summary: Vec<(String, String)>,
    pub raw: String,
}

fn whois_tcp_query(server: &str, query: &str) -> Result<String, String> {
    let addr = (server, 43)
        .to_socket_addrs()
        .map_err(|e| format!("Gagal resolve WHOIS server '{}': {}", server, e))?
        .next()
        .ok_or_else(|| format!("WHOIS server '{}' tidak ditemukan", server))?;

    let timeout = Duration::from_secs(5);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("Gagal koneksi ke {}:43: {}", server, e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!("{}\r\n", query);
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Gagal kirim WHOIS query: {}", e))?;

    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

fn find_whois_referral(text: &str) -> Option<String> {
    for line in text.lines() {
        let l = line.trim();
        let lower = l.to_ascii_lowercase();
        for prefix in [
            "refer:",
            "whois:",
            "registrar whois server:",
            "whois server:",
        ] {
            if lower.starts_with(prefix) {
                let val = l[prefix.len()..].trim().trim_start_matches("http://").trim_start_matches("https://");
                let host = val.split('/').next().unwrap_or("").trim();
                if !host.is_empty() && host.contains('.') {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}

fn extract_whois_summary(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let wanted = [
        ("domain name:", "Domain"),
        ("registrar:", "Registrar"),
        ("creation date:", "Created"),
        ("updated date:", "Updated"),
        ("registry expiry date:", "Expires"),
        ("expiration date:", "Expires"),
        ("name server:", "Name Server"),
        ("nserver:", "Name Server"),
        ("netname:", "NetName"),
        ("orgname:", "Organization"),
        ("organization:", "Organization"),
        ("descr:", "Description"),
        ("country:", "Country"),
        ("cidr:", "CIDR"),
        ("inetnum:", "Range"),
    ];
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('%') || l.starts_with('#') {
            continue;
        }
        let lower = l.to_ascii_lowercase();
        for &(pat, label) in &wanted {
            if lower.starts_with(pat) {
                let val = l[pat.len()..].trim();
                if !val.is_empty() && out.len() < 18 {
                    let entry = (label.to_string(), val.to_string());
                    if !out.contains(&entry) {
                        out.push(entry);
                    }
                }
                break;
            }
        }
    }
    out
}

pub fn query_whois(raw_query: &str, custom_server: Option<&str>) -> Result<WhoisResult, String> {
    let query = raw_query.trim().to_string();
    if query.is_empty() {
        return Err("Query WHOIS tidak boleh kosong (domain, IP, atau ASN)".into());
    }

    let mut servers = Vec::new();
    let first_server = match custom_server {
        Some(s) if !s.trim().is_empty() => s.trim().trim_start_matches('@').to_string(),
        _ => "whois.iana.org".to_string(),
    };

    let mut current_server = first_server;
    let mut last_resp = String::new();

    for _hop in 0..3 {
        if servers.contains(&current_server) {
            break;
        }
        servers.push(current_server.clone());
        let resp = whois_tcp_query(&current_server, &query)?;
        let next = find_whois_referral(&resp);
        last_resp = resp;
        match next {
            Some(ref_srv) if !servers.contains(&ref_srv) && custom_server.is_none() => {
                current_server = ref_srv;
            }
            _ => break,
        }
    }

    let summary = extract_whois_summary(&last_resp);
    Ok(WhoisResult {
        query,
        servers_queried: servers,
        summary,
        raw: last_resp,
    })
}

// ============================================================================
// 4. IP Subnet & CIDR Calculator (IPv4 & IPv6)
// ============================================================================

#[derive(Debug, Clone)]
pub struct IpCalcResult {
    pub input: String,
    pub family: &'static str,
    pub prefix: u32,
    pub split_prefix: Option<u32>,
    pub rows: Vec<(String, String)>,
    pub subnets: Vec<(String, String, String, String)>, // (CIDR, First-Last, Broadcast, Hosts)
    pub formatted: String,
}

fn netmask_to_prefix_v4(mask: Ipv4Addr) -> Option<u32> {
    let v = u32::from(mask);
    let ones = v.leading_ones();
    let expected = if ones == 0 { 0 } else { !0u32 << (32 - ones) };
    if v == expected { Some(ones) } else { None }
}

fn fmt_ipv4_binary(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{:08b}.{:08b}.{:08b}.{:08b}", o[0], o[1], o[2], o[3])
}

pub fn calculate_ip(input_raw: &str) -> Result<IpCalcResult, String> {
    calculate_ip_with_split(input_raw, None)
}

pub fn calculate_ip_with_split(
    input_raw: &str,
    split_prefix_opt: Option<u32>,
) -> Result<IpCalcResult, String> {
    let trimmed = input_raw.trim();
    if trimmed.is_empty() {
        return Err("Masukkan IP/CIDR (contoh: 192.168.1.10/24 atau 2001:db8::1/64)".into());
    }

    // Parse "IP/prefix" or "IP NETMASK" or bare "IP"
    let (ip_str, prefix_opt): (&str, Option<u32>) = if let Some((a, b)) = trimmed.split_once('/') {
        let p = b
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("Prefix CIDR tidak valid: '{}'", b))?;
        (a.trim(), Some(p))
    } else if let Some((a, b)) = trimmed.split_once(' ') {
        let mask: Ipv4Addr = b
            .trim()
            .parse()
            .map_err(|_| format!("Subnet mask tidak valid: '{}'", b))?;
        let p = netmask_to_prefix_v4(mask)
            .ok_or_else(|| format!("Subnet mask tidak contiguous: '{}'", b))?;
        (a.trim(), Some(p))
    } else {
        (trimmed, None)
    };

    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| format!("Alamat IP tidak valid: '{}'", ip_str))?;

    match ip {
        IpAddr::V4(v4) => {
            let prefix = prefix_opt.unwrap_or(24);
            if prefix > 32 {
                return Err(format!("Prefix IPv4 harus 0..=32 (diberikan /{})", prefix));
            }
            let ip_u32 = u32::from(v4);
            let mask_u32 = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
            let wild_u32 = !mask_u32;
            let net_u32 = ip_u32 & mask_u32;
            let bcast_u32 = net_u32 | wild_u32;

            let total_addrs: u64 = 1u64 << (32 - prefix);
            let (first_host, last_host, usable) = match prefix {
                32 => (Ipv4Addr::from(net_u32), Ipv4Addr::from(net_u32), 1u64),
                31 => (Ipv4Addr::from(net_u32), Ipv4Addr::from(bcast_u32), 2u64),
                _ => (
                    Ipv4Addr::from(net_u32 + 1),
                    Ipv4Addr::from(bcast_u32 - 1),
                    total_addrs.saturating_sub(2),
                ),
            };

            let o = v4.octets();
            let ip_class = match o[0] {
                0..=127 => "Class A",
                128..=191 => "Class B",
                192..=223 => "Class C",
                224..=239 => "Class D (Multicast)",
                _ => "Class E (Reserved)",
            };
            let scope = if v4.is_private() {
                "Private (RFC 1918)"
            } else if v4.is_loopback() {
                "Loopback (127.0.0.0/8)"
            } else if v4.is_link_local() {
                "Link-Local (169.254.0.0/16)"
            } else if o[0] == 100 && (o[1] & 0xC0) == 64 {
                "CGNAT (RFC 6598 100.64.0.0/10)"
            } else if v4.is_multicast() {
                "Multicast"
            } else {
                "Public Global Unicast"
            };

            let mask_ip = Ipv4Addr::from(mask_u32);
            let wild_ip = Ipv4Addr::from(wild_u32);
            let net_ip = Ipv4Addr::from(net_u32);
            let bcast_ip = Ipv4Addr::from(bcast_u32);
            let ptr = format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0]);

            let rows = vec![
                ("IP Address".into(), format!("{}/{}", v4, prefix)),
                ("Network Address".into(), format!("{}/{}", net_ip, prefix)),
                ("Broadcast Address".into(), bcast_ip.to_string()),
                ("Subnet Mask".into(), format!("{} (/{})", mask_ip, prefix)),
                ("Wildcard Mask".into(), wild_ip.to_string()),
                ("Host Range".into(), format!("{}  —  {}", first_host, last_host)),
                ("Total Addresses".into(), total_addrs.to_string()),
                ("Usable Hosts".into(), usable.to_string()),
                ("Class / Scope".into(), format!("{}  •  {}", ip_class, scope)),
                ("Binary IP".into(), fmt_ipv4_binary(v4)),
                ("Binary Mask".into(), fmt_ipv4_binary(mask_ip)),
                ("Hex / Integer".into(), format!("0x{:08X}  ({})", ip_u32, ip_u32)),
                ("Reverse PTR".into(), ptr),
            ];

            // Generate sub-subnets (supports splitting up to /29 or /30, capped at 256 entries)
            let mut subnets = Vec::new();
            let chosen_split = if prefix < 30 {
                let target_p = split_prefix_opt
                    .filter(|&sp| sp > prefix && sp <= 30)
                    .unwrap_or_else(|| (prefix + 2).min(29));
                if target_p > prefix && target_p <= 30 {
                    let step: u64 = 1u64 << (32 - target_p);
                    let total_children: u64 = 1u64 << (target_p - prefix);
                    let count = total_children.min(256);
                    for idx in 0..count {
                        let s_net = (net_u32 as u64 + idx * step) as u32;
                        let s_bcast = (s_net as u64 + step - 1) as u32;
                        let s_usable = step.saturating_sub(2);
                        subnets.push((
                            format!("{}/{}", Ipv4Addr::from(s_net), target_p),
                            format!("{} — {}", Ipv4Addr::from(s_net + 1), Ipv4Addr::from(s_bcast - 1)),
                            Ipv4Addr::from(s_bcast).to_string(),
                            format!("{} hosts", s_usable),
                        ));
                    }
                    Some(target_p)
                } else {
                    None
                }
            } else {
                None
            };

            let mut formatted = format!("=== IPv4 Subnet Calculator: {}/{} ===\n", v4, prefix);
            for (k, v) in &rows {
                formatted.push_str(&format!("{:<18}: {}\n", k, v));
            }
            if !subnets.is_empty() {
                formatted.push_str(&format!(
                    "\nSub-Subnet Split (/{} — {} subnets):\n",
                    chosen_split.unwrap_or(prefix),
                    subnets.len()
                ));
                for (c, r, b, h) in &subnets {
                    formatted.push_str(&format!("  {:<18}  {:<33}  bcast:{:<15}  {}\n", c, r, b, h));
                }
            }

            Ok(IpCalcResult {
                input: trimmed.to_string(),
                family: "IPv4",
                prefix,
                split_prefix: chosen_split,
                rows,
                subnets,
                formatted,
            })
        }
        IpAddr::V6(v6) => {
            let prefix = prefix_opt.unwrap_or(64);
            if prefix > 128 {
                return Err(format!("Prefix IPv6 harus 0..=128 (diberikan /{})", prefix));
            }
            let ip_u128 = u128::from(v6);
            let mask_u128 = if prefix == 0 { 0 } else { !0u128 << (128 - prefix) };
            let net_u128 = ip_u128 & mask_u128;
            let end_u128 = net_u128 | !mask_u128;

            let segs = v6.segments();
            let expanded = format!(
                "{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}",
                segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7]
            );
            let is_global = (segs[0] & 0xE000) == 0x2000;
            let scope = if v6.is_loopback() {
                "Loopback (::1/128)"
            } else if v6.is_unspecified() {
                "Unspecified (::/128)"
            } else if (segs[0] & 0xFFC0) == 0xFE80 {
                "Link-Local (fe80::/10)"
            } else if (segs[0] & 0xFE00) == 0xFC00 {
                "Unique Local (fc00::/7)"
            } else if (segs[0] & 0xFF00) == 0xFF00 {
                "Multicast (ff00::/8)"
            } else if segs[0] == 0x2001 && segs[1] == 0x0DB8 {
                "Global Unicast — Documentation (2001:db8::/32)"
            } else if is_global {
                "Global Unicast (2000::/3)"
            } else {
                "Reserved / IETF Special"
            };

            let alloc_role = if is_global && (32..=64).contains(&prefix) {
                match prefix {
                    32 => "RIR Allocation (ISP / LIR)",
                    33..=44 => "ISP Regional / Aggregation Block",
                    45..=48 => "Site / Organization Allocation (/48)",
                    49..=52 => "Campus / Medium Site (/52)",
                    53..=56 => "SOHO / Broadband Subscriber (/56)",
                    57..=60 => "Small LAN / Home Router (/60)",
                    61..=63 => "Multi-LAN Segment",
                    64 => "Standard LAN Subnet (SLAAC /64)",
                    _ => "Global Prefix",
                }
            } else if prefix < 32 {
                "Supernet / RIR Pool (< /32)"
            } else {
                "Host / Point-to-Point (> /64)"
            };

            let slash64s = if prefix <= 64 {
                let n = 1u128 << (64 - prefix);
                format!("2^{} ({})", 64 - prefix, n)
            } else {
                "< 1 (/64)".into()
            };
            let global_breakdown = if prefix <= 48 {
                format!(
                    "{} × /48  •  {} × /56  •  {} × /64",
                    1u128 << (48 - prefix),
                    1u128 << (56 - prefix),
                    1u128 << (64 - prefix)
                )
            } else if prefix <= 56 {
                format!(
                    "{} × /56  •  {} × /64",
                    1u128 << (56 - prefix),
                    1u128 << (64 - prefix)
                )
            } else if prefix <= 64 {
                format!("{} × /64 (SLAAC)", 1u128 << (64 - prefix))
            } else {
                format!("2^{} alamat", 128 - prefix)
            };
            let ptr = crate::dig::reverse_ip_to_arpa(&v6.to_string()).unwrap_or_default();

            let rows = vec![
                ("IPv6 Compressed".into(), format!("{}/{}", v6, prefix)),
                ("IPv6 Expanded".into(), expanded),
                ("Network Prefix".into(), format!("{}/{}", Ipv6Addr::from(net_u128), prefix)),
                ("End Address".into(), Ipv6Addr::from(end_u128).to_string()),
                ("Scope".into(), scope.to_string()),
                ("Global Role".into(), alloc_role.to_string()),
                ("Global Breakdown".into(), global_breakdown),
                ("Total /64 Subnets".into(), slash64s),
                ("Reverse PTR".into(), ptr),
            ];

            // IPv6 Global Sub-Subnet Split (/32 sampai /64, preview maks 64 subnet)
            let mut subnets = Vec::new();
            let mut total_children_v6: u128 = 0;
            let chosen_split = if prefix < 64 {
                let default_split = match prefix {
                    0..=35 => 48,
                    36..=47 => 48,
                    48..=55 => 56,
                    56..=59 => 60,
                    _ => 64,
                };
                let target_p = split_prefix_opt
                    .filter(|&sp| sp > prefix && sp <= 64)
                    .unwrap_or(default_split);
                if target_p > prefix && target_p <= 64 {
                    let shift = 128 - target_p;
                    let step: u128 = 1u128 << shift;
                    let total_children: u128 = 1u128 << (target_p - prefix);
                    total_children_v6 = total_children;
                    let count = total_children.min(64);
                    let per_sub_64 = 1u128 << (64 - target_p);
                    let cap_str = if target_p == 64 {
                        "1 × /64 (SLAAC)".to_string()
                    } else {
                        format!("{} × /64", per_sub_64)
                    };
                    for idx in 0..count {
                        let s_net = net_u128.wrapping_add(idx.wrapping_mul(step));
                        let s_end = s_net | (step - 1);
                        subnets.push((
                            format!("{}/{}", Ipv6Addr::from(s_net), target_p),
                            format!("{} — {}", Ipv6Addr::from(s_net), Ipv6Addr::from(s_end)),
                            Ipv6Addr::from(s_end).to_string(),
                            cap_str.clone(),
                        ));
                    }
                    Some(target_p)
                } else {
                    None
                }
            } else {
                None
            };

            let mut formatted = format!("=== IPv6 Subnet Calculator: {}/{} ===\n", v6, prefix);
            for (k, v) in &rows {
                formatted.push_str(&format!("{:<18}: {}\n", k, v));
            }
            if !subnets.is_empty() {
                formatted.push_str(&format!(
                    "\nIPv6 Sub-Subnet Split (/{} — {} total, menampilkan {} pertama):\n",
                    chosen_split.unwrap_or(prefix),
                    total_children_v6,
                    subnets.len()
                ));
                for (c, r, _, cap) in &subnets {
                    formatted.push_str(&format!("  {:<26}  {:<54}  {}\n", c, r, cap));
                }
            }

            Ok(IpCalcResult {
                input: trimmed.to_string(),
                family: "IPv6",
                prefix,
                split_prefix: chosen_split,
                rows,
                subnets,
                formatted,
            })
        }
    }
}

// ============================================================================
// CLI Entry Points for `mtr-rs ssl`, `mtr-rs route`, `mtr-rs whois`, `mtr-rs ipcalc`
// ============================================================================

pub fn run_ssl_cli(args: &[String]) -> i32 {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!("Usage: mtr-rs ssl <host>[:port] [-p <port>]");
        return 0;
    }
    let mut host = args[0].clone();
    let mut port = 443u16;
    if let Some((h, p)) = host.clone().rsplit_once(':') {
        if let Ok(pn) = p.parse::<u16>() {
            host = h.to_string();
            port = pn;
        }
    }
    if let Some(pos) = args.iter().position(|a| a == "-p") {
        if let Some(p) = args.get(pos + 1).and_then(|s| s.parse::<u16>().ok()) {
            port = p;
        }
    }
    match analyze_tls(&host, port) {
        Ok(res) => {
            print!("{}", res.formatted);
            0
        }
        Err(e) => {
            eprintln!("mtr-rs ssl: {}", e);
            1
        }
    }
}

pub fn run_route_cli() -> i32 {
    let rt = get_routing_table();
    print!("{}", rt.formatted);
    0
}

pub fn run_whois_cli(args: &[String]) -> i32 {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!("Usage: mtr-rs whois <domain|ip|asn> [@server]");
        return 0;
    }
    let mut query = String::new();
    let mut server: Option<String> = None;
    for a in args {
        if a.starts_with('@') {
            server = Some(a.clone());
        } else if query.is_empty() {
            query = a.clone();
        }
    }
    match query_whois(&query, server.as_deref()) {
        Ok(res) => {
            println!("; WHOIS servers: {}\n", res.servers_queried.join(" -> "));
            print!("{}", res.raw);
            0
        }
        Err(e) => {
            eprintln!("mtr-rs whois: {}", e);
            1
        }
    }
}

pub fn run_ipcalc_cli(args: &[String]) -> i32 {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!("Usage: mtr-rs ipcalc <ip/cidr> [/<split-prefix>]  (contoh: mtr-rs ipcalc 192.168.1.0/24 /29)");
        return 0;
    }
    let mut split_opt: Option<u32> = None;
    let mut parts: Vec<String> = Vec::new();
    for a in args {
        if let Some(sp) = a.strip_prefix('/') {
            if let Ok(n) = sp.parse::<u32>() {
                split_opt = Some(n);
                continue;
            }
        }
        parts.push(a.clone());
    }
    let joined = parts.join(" ");
    match calculate_ip_with_split(&joined, split_opt) {
        Ok(res) => {
            print!("{}", res.formatted);
            0
        }
        Err(e) => {
            eprintln!("mtr-rs ipcalc: {}", e);
            1
        }
    }
}

// ============================================================================
// 5. TCP Port Accessibility Test (`mtr-rs tcp` / `mtr-rs tcp6`)
// ============================================================================

pub fn run_tcp_cli(args: &[String], force_v6_alias: bool) -> i32 {
    let cmd_name = if force_v6_alias { "tcp6" } else { "tcp" };
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "Usage: mtr-rs {} <HOST[:PORT]> [OPTIONS]\n\n\
             TCP port accessibility & latency test (default port: 80).\n\
             Use 'tcp6' alias (or -6) to force IPv6.\n\n\
             Examples:\n\
               mtr-rs tcp 103.250.11.168:22020\n\
               mtr-rs tcp [2607:f8b0::2]:80\n\
               mtr-rs tcp example.com:443\n\
               mtr-rs tcp example.com\n\
               mtr-rs tcp6 google.com:443\n\n\
             Options:\n\
               -c <N>    Number of TCP probes (default: 4, 0 = 1 quick check)\n\
               -t <SEC>  Timeout per probe in seconds (default: 2.0)\n\
               -i <SEC>  Interval between probes in seconds (default: 0.5)\n\
               -4        Force IPv4\n\
               -6        Force IPv6",
            cmd_name
        );
        return 0;
    }

    let mut target_raw: Option<String> = None;
    let mut count: usize = 4;
    let mut timeout_secs: f64 = 2.0;
    let mut interval_secs: f64 = 0.5;
    let mut force_v4 = false;
    let mut force_v6 = force_v6_alias;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-4" => force_v4 = true,
            "-6" => force_v6 = true,
            "-c" | "--count" => {
                if let Some(v) = args.get(i + 1) {
                    if let Ok(n) = v.parse::<usize>() {
                        count = n.max(1);
                    }
                    i += 1;
                }
            }
            "-t" | "--timeout" => {
                if let Some(v) = args.get(i + 1) {
                    if let Ok(n) = v.parse::<f64>() {
                        timeout_secs = n.clamp(0.2, 30.0);
                    }
                    i += 1;
                }
            }
            "-i" | "--interval" => {
                if let Some(v) = args.get(i + 1) {
                    if let Ok(n) = v.parse::<f64>() {
                        interval_secs = n.clamp(0.05, 60.0);
                    }
                    i += 1;
                }
            }
            other if !other.starts_with('-') => {
                if target_raw.is_none() {
                    target_raw = Some(other.to_string());
                }
            }
            other => {
                eprintln!("mtr-rs {}: unknown option '{}'", cmd_name, other);
                return 2;
            }
        }
        i += 1;
    }

    if force_v4 && force_v6 {
        eprintln!("mtr-rs {}: cannot combine -4 and -6", cmd_name);
        return 2;
    }

    let raw = match target_raw {
        Some(t) => t,
        None => {
            eprintln!("mtr-rs {}: missing target (example: mtr-rs {} 1.2.3.4:80)", cmd_name, cmd_name);
            return 2;
        }
    };

    let (host, parsed_port) = crate::probe::parse_target_host_port(&raw);
    let port = parsed_port.unwrap_or(80);

    // Resolve host respecting IPv4/IPv6 preference
    let resolved_ip = if let Ok(ip) = host.parse::<IpAddr>() {
        if force_v4 && !ip.is_ipv4() {
            eprintln!("mtr-rs {}: target '{}' is IPv6, but IPv4 was forced", cmd_name, host);
            return 1;
        }
        if force_v6 && !ip.is_ipv6() {
            eprintln!("mtr-rs {}: target '{}' is IPv4, but IPv6 was forced", cmd_name, host);
            return 1;
        }
        ip
    } else {
        let addrs: Vec<IpAddr> = match (host.as_str(), port).to_socket_addrs() {
            Ok(iter) => iter.map(|sa| sa.ip()).collect(),
            Err(e) => {
                eprintln!("mtr-rs {}: failed to resolve '{}': {}", cmd_name, host, e);
                return 1;
            }
        };
        let picked = if force_v4 {
            addrs.into_iter().find(|ip| ip.is_ipv4())
        } else if force_v6 {
            addrs.into_iter().find(|ip| ip.is_ipv6())
        } else {
            addrs.into_iter().next()
        };
        match picked {
            Some(ip) => ip,
            None => {
                eprintln!(
                    "mtr-rs {}: no {} address found for '{}'",
                    cmd_name,
                    if force_v6 { "IPv6" } else if force_v4 { "IPv4" } else { "IP" },
                    host
                );
                return 1;
            }
        }
    };

    let sa = std::net::SocketAddr::new(resolved_ip, port);
    let timeout = Duration::from_secs_f64(timeout_secs);
    let interval = Duration::from_secs_f64(interval_secs);

    let target_disp = match resolved_ip {
        IpAddr::V6(_) => format!("[{}]:{}", resolved_ip, port),
        IpAddr::V4(_) => format!("{}:{}", resolved_ip, port),
    };
    println!(
        "TCP probe to {} ({}) — {} probes, timeout {:.1}s",
        if host == resolved_ip.to_string() {
            target_disp.clone()
        } else {
            format!("{}:{}", host, port)
        },
        target_disp,
        count,
        timeout_secs
    );

    let mut open_count: usize = 0;
    let mut closed_count: usize = 0;
    let mut timeout_count: usize = 0;
    let mut rtts: Vec<f64> = Vec::new();

    for seq in 1..=count {
        let start = Instant::now();
        match TcpStream::connect_timeout(&sa, timeout) {
            Ok(stream) => {
                let ms = start.elapsed().as_secs_f64() * 1000.0;
                drop(stream);
                open_count += 1;
                rtts.push(ms);
                println!("  seq={:<2}  {:<28}  OPEN      time={:.2} ms", seq, target_disp, ms);
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                let ms = start.elapsed().as_secs_f64() * 1000.0;
                closed_count += 1;
                rtts.push(ms);
                println!("  seq={:<2}  {:<28}  CLOSED    time={:.2} ms (connection refused)", seq, target_disp, ms);
            }
            Err(e) => {
                let ms = start.elapsed().as_secs_f64() * 1000.0;
                timeout_count += 1;
                let reason = if e.kind() == std::io::ErrorKind::TimedOut {
                    "timeout"
                } else {
                    "unreachable"
                };
                println!("  seq={:<2}  {:<28}  FILTERED  time={:.2} ms ({})", seq, target_disp, ms, reason);
            }
        }
        if seq < count {
            std::thread::sleep(interval);
        }
    }

    let overall = if open_count > 0 {
        "UP (OPEN)"
    } else if closed_count > 0 {
        "HOST UP / PORT CLOSED"
    } else {
        "DOWN / FILTERED"
    };

    println!("\n--- {} TCP statistics ---", target_disp);
    println!(
        "Status: {} | sent={}, open={}, closed={}, filtered/timeout={}",
        overall, count, open_count, closed_count, timeout_count
    );
    if !rtts.is_empty() {
        let min = rtts.iter().copied().fold(f64::INFINITY, f64::min);
        let max = rtts.iter().copied().fold(0.0f64, f64::max);
        let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
        println!("RTT: min={:.2} ms, avg={:.2} ms, max={:.2} ms", min, avg, max);
    }

    if open_count > 0 { 0 } else { 1 }
}
