#[cfg(unix)]
#[path = "probe_unix.rs"]
mod platform;

#[cfg(windows)]
#[path = "probe_windows.rs"]
mod platform;

pub use platform::{detect_backend, run_probe_loop, BackendKind, ProbeConfig};

/// Parse a target string that may optionally include a TCP port:
/// - `103.250.11.168:22020` -> `("103.250.11.168", Some(22020))`
/// - `[2001:db8::1]:443`    -> `("2001:db8::1", Some(443))`
/// - `example.com:8080`     -> `("example.com", Some(8080))`
/// - `2001:db8::1`          -> `("2001:db8::1", None)`
/// - `1.1.1.1`              -> `("1.1.1.1", None)`
pub fn parse_target_host_port(raw: &str) -> (String, Option<u16>) {
    let trimmed = raw.trim();
    // Bracketed IPv6 with optional port: [::1]:443 or [::1]
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].to_string();
            let after = &rest[end + 1..];
            if let Some(port_str) = after.strip_prefix(':') {
                if let Ok(port) = port_str.parse::<u16>() {
                    if port > 0 {
                        return (host, Some(port));
                    }
                }
            }
            return (host, None);
        }
    }
    // Single colon: IPv4:port or hostname:port (bare IPv6 has >= 2 colons)
    if let Some(idx) = trimmed.rfind(':') {
        if trimmed[..idx].find(':').is_none() {
            if let Ok(port) = trimmed[idx + 1..].parse::<u16>() {
                if port > 0 {
                    return (trimmed[..idx].to_string(), Some(port));
                }
            }
        }
    }
    (trimmed.to_string(), None)
}
