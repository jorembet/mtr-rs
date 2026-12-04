#![allow(dead_code)]

mod asn;
mod probe;
mod stats;

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jstring};
use jni::JNIEnv;
use serde::Serialize;

use crate::asn::AsnCache;
use crate::probe::{detect_backend, run_probe_loop, BackendKind, ProbeConfig};
use crate::stats::{detect_local_ip, get_local_hostname, DnsCache, MtrState};

struct ActiveSession {
    state: Arc<Mutex<MtrState>>,
    dns: DnsCache,
    asn: AsnCache,
    stop_flag: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

static SESSION: OnceLock<Mutex<Option<ActiveSession>>> = OnceLock::new();

fn session_slot() -> &'static Mutex<Option<ActiveSession>> {
    SESSION.get_or_init(|| Mutex::new(None))
}

#[derive(Serialize)]
struct HopSnapshot {
    ttl: u8,
    ip: Option<String>,
    host: String,
    asn: Option<String>,
    loss_pct: f64,
    sent: u64,
    received: u64,
    last_ms: f64,
    avg_ms: f64,
    best_ms: f64,
    worst_ms: f64,
    stdev_ms: f64,
    waiting: bool,
}

#[derive(Serialize)]
struct SessionSnapshot {
    running: bool,
    paused: bool,
    backend: String,
    target_host: String,
    target_ip: String,
    local_ip: String,
    cycles: u64,
    hops: Vec<HopSnapshot>,
}

fn resolve_target(target: &str, ip_mode: i32) -> Result<IpAddr, String> {
    // ip_mode: 0 = Auto, 4 = IPv4, 6 = IPv6
    if let Ok(ip) = target.parse::<IpAddr>() {
        if ip_mode == 4 && !ip.is_ipv4() {
            return Err("Target is IPv6, but IPv4 mode is selected".to_string());
        }
        if ip_mode == 6 && !ip.is_ipv6() {
            return Err("Target is IPv4, but IPv6 mode is selected".to_string());
        }
        return Ok(ip);
    }

    let addrs: Vec<IpAddr> = (target, 0)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{}': {}", target, e))?
        .map(|sa| sa.ip())
        .collect();

    match ip_mode {
        4 => addrs
            .into_iter()
            .find(|ip| ip.is_ipv4())
            .ok_or_else(|| format!("No IPv4 address found for '{}'", target)),
        6 => addrs
            .into_iter()
            .find(|ip| ip.is_ipv6())
            .ok_or_else(|| format!("No IPv6 address found for '{}'", target)),
        _ => addrs
            .into_iter()
            .next()
            .ok_or_else(|| format!("No address found for '{}'", target)),
    }
}

fn stop_active_session_locked(slot: &mut Option<ActiveSession>) {
    if let Some(mut sess) = slot.take() {
        sess.stop_flag.store(true, Ordering::Relaxed);
        if let Some(h) = sess.handle.take() {
            let _ = h.join();
        }
    }
}

fn to_jstring(env: &JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_mtrrs_app_MtrBridge_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    target: JString,
    ip_mode: jint,
    max_ttl: jint,
    resolve_dns: jboolean,
    show_ips: jboolean,
    show_asn: jboolean,
) -> jstring {
    let target_str: String = match env.get_string(&target) {
        Ok(s) => s.into(),
        Err(e) => return to_jstring(&env, &format!("Invalid target string: {}", e)),
    };
    let target_str = target_str.trim().to_string();
    if target_str.is_empty() {
        return to_jstring(&env, "Target host cannot be empty");
    }

    let target_ip = match resolve_target(&target_str, ip_mode) {
        Ok(ip) => ip,
        Err(e) => return to_jstring(&env, &e),
    };

    let backend = match detect_backend(target_ip, BackendKind::Auto) {
        Ok(b) => b,
        Err(e) => return to_jstring(&env, &e),
    };

    let max_ttl_u8 = (max_ttl.clamp(1, 64)) as u8;
    let local_host = get_local_hostname();
    let local_ip = detect_local_ip(target_ip);

    let state = Arc::new(Mutex::new(MtrState::new(
        local_host,
        local_ip,
        target_str,
        target_ip,
        backend.name().to_string(),
        max_ttl_u8,
        resolve_dns != 0,
        show_ips != 0,
        show_asn != 0,
    )));
    let dns = DnsCache::new();
    let asn = AsnCache::new();
    let stop_flag = Arc::new(AtomicBool::new(false));

    let probe_cfg = ProbeConfig {
        target_ip,
        max_ttl: max_ttl_u8,
        timeout: Duration::from_secs(1),
        interval: Duration::from_secs(1),
        max_cycles: None,
        backend,
    };

    let st_bg = Arc::clone(&state);
    let stop_bg = Arc::clone(&stop_flag);
    let handle = thread::spawn(move || {
        run_probe_loop(probe_cfg, st_bg, stop_bg);
    });

    if let Ok(mut slot) = session_slot().lock() {
        stop_active_session_locked(&mut slot);
        *slot = Some(ActiveSession {
            state,
            dns,
            asn,
            stop_flag,
            handle: Some(handle),
        });
    }

    to_jstring(&env, "")
}

#[no_mangle]
pub extern "system" fn Java_com_mtrrs_app_MtrBridge_nativeStop(_env: JNIEnv, _class: JClass) {
    if let Ok(mut slot) = session_slot().lock() {
        stop_active_session_locked(&mut slot);
    }
}

#[no_mangle]
pub extern "system" fn Java_com_mtrrs_app_MtrBridge_nativeReset(_env: JNIEnv, _class: JClass) {
    if let Ok(slot) = session_slot().lock() {
        if let Some(sess) = slot.as_ref() {
            if let Ok(mut st) = sess.state.lock() {
                st.reset();
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_mtrrs_app_MtrBridge_nativeTogglePause(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Ok(slot) = session_slot().lock() {
        if let Some(sess) = slot.as_ref() {
            if let Ok(mut st) = sess.state.lock() {
                st.paused = !st.paused;
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_mtrrs_app_MtrBridge_nativeSetFlags(
    _env: JNIEnv,
    _class: JClass,
    resolve_dns: jboolean,
    show_ips: jboolean,
    show_asn: jboolean,
) {
    if let Ok(slot) = session_slot().lock() {
        if let Some(sess) = slot.as_ref() {
            if let Ok(mut st) = sess.state.lock() {
                st.resolve_dns = resolve_dns != 0;
                st.show_ips = show_ips != 0;
                st.show_asn = show_asn != 0;
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_mtrrs_app_MtrBridge_nativeGetSnapshotJson(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let snapshot = if let Ok(slot) = session_slot().lock() {
        if let Some(sess) = slot.as_ref() {
            if let Ok(st) = sess.state.lock() {
                let visible = st.visible_hops();
                let mut hops = Vec::with_capacity(visible);
                for hop in &st.hops[..visible] {
                    match hop.addr {
                        Some(ip) => {
                            let host =
                                sess.dns
                                    .display_host_formatted(ip, st.resolve_dns, st.show_ips);
                            let asn_val = if st.show_asn {
                                Some(sess.asn.lookup(ip))
                            } else {
                                None
                            };
                            hops.push(HopSnapshot {
                                ttl: hop.ttl,
                                ip: Some(ip.to_string()),
                                host,
                                asn: asn_val,
                                loss_pct: hop.loss_pct(),
                                sent: hop.sent,
                                received: hop.received,
                                last_ms: hop.last_ms.unwrap_or(0.0),
                                avg_ms: hop.avg_ms().unwrap_or(0.0),
                                best_ms: hop.best_ms.unwrap_or(0.0),
                                worst_ms: hop.worst_ms.unwrap_or(0.0),
                                stdev_ms: hop.stdev_ms().unwrap_or(0.0),
                                waiting: false,
                            });
                        }
                        None => {
                            hops.push(HopSnapshot {
                                ttl: hop.ttl,
                                ip: None,
                                host: "(waiting for reply)".to_string(),
                                asn: None,
                                loss_pct: hop.loss_pct(),
                                sent: hop.sent,
                                received: hop.received,
                                last_ms: 0.0,
                                avg_ms: 0.0,
                                best_ms: 0.0,
                                worst_ms: 0.0,
                                stdev_ms: 0.0,
                                waiting: true,
                            });
                        }
                    }
                }
                SessionSnapshot {
                    running: !sess.stop_flag.load(Ordering::Relaxed),
                    paused: st.paused,
                    backend: st.backend_name.clone(),
                    target_host: st.target_host.clone(),
                    target_ip: st.target_ip.to_string(),
                    local_ip: st.local_ip.clone(),
                    cycles: st.cycles,
                    hops,
                }
            } else {
                empty_snapshot()
            }
        } else {
            empty_snapshot()
        }
    } else {
        empty_snapshot()
    };

    let json = serde_json::to_string(&snapshot).unwrap_or_else(|_| "{}".to_string());
    to_jstring(&env, &json)
}

fn empty_snapshot() -> SessionSnapshot {
    SessionSnapshot {
        running: false,
        paused: false,
        backend: String::new(),
        target_host: String::new(),
        target_ip: String::new(),
        local_ip: String::new(),
        cycles: 0,
        hops: Vec::new(),
    }
}
