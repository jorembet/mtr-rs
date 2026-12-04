#[cfg(unix)]
#[path = "probe_unix.rs"]
mod platform;

#[cfg(windows)]
#[path = "probe_windows.rs"]
mod platform;

pub use platform::{detect_backend, run_probe_loop, BackendKind, ProbeConfig};
