#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod icon;

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use eframe::egui::{self, Color32, RichText};
use flate2::read::GzDecoder;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const APP_NAME: &str = "mtr-rs";
#[cfg(windows)]
const PUBLISHER: &str = "mtr-rs";

#[cfg(windows)]
const CLI_BIN_GZ: &[u8] = include_bytes!("../target/release/mtr-rs.exe.gz");
#[cfg(windows)]
const GUI_BIN_GZ: &[u8] = include_bytes!("../target/release/mtr-rs-gui.exe.gz");
#[cfg(windows)]
const CLI_BIN_NAME: &str = "mtr-rs.exe";
#[cfg(windows)]
const GUI_BIN_NAME: &str = "mtr-rs-gui.exe";
#[cfg(windows)]
const PLATFORM_LABEL: &str = "Windows";

#[cfg(unix)]
const CLI_BIN_GZ: &[u8] = include_bytes!("../target/release/mtr-rs.gz");
#[cfg(unix)]
const GUI_BIN_GZ: &[u8] = include_bytes!("../target/release/mtr-rs-gui.gz");
#[cfg(unix)]
const CLI_BIN_NAME: &str = "mtr-rs";
#[cfg(unix)]
const GUI_BIN_NAME: &str = "mtr-rs-gui";
#[cfg(unix)]
const PLATFORM_LABEL: &str = "Linux";

#[cfg(unix)]
const APP_ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="14 14 80 80" width="128" height="128">
  <defs>
    <clipPath id="squircle">
      <rect x="14" y="14" width="80" height="80" rx="18" ry="18"/>
    </clipPath>
  </defs>
  <g clip-path="url(#squircle)">
    <!-- Deep terminal dark background (matches Android ic_launcher_background) -->
    <rect x="0" y="0" width="108" height="108" fill="#181A20"/>

    <!-- Subtle radar concentric rings & crosshair -->
    <circle cx="54" cy="54" r="36" fill="none" stroke="#232B3A" stroke-width="1.2"/>
    <circle cx="54" cy="54" r="24" fill="none" stroke="#232B3A" stroke-width="1.0"/>
    <path d="M18,54 L90,54 M54,18 L54,90" fill="none" stroke="#1F2532" stroke-width="0.9"/>

    <!-- Soft glow behind traceroute path -->
    <path d="M30,72 L46,58 L60,64 L76,38" fill="none" stroke="#8BE9FD" stroke-opacity="0.2" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/>

    <!-- Main traceroute hop path -->
    <path d="M30,72 L46,58 L60,64 L76,38" fill="none" stroke="#8BE9FD" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round"/>

    <!-- Target outer pulse ring -->
    <circle cx="76" cy="38" r="11" fill="none" stroke="#50FA7B" stroke-width="2.0"/>

    <!-- Hop 1: Source node (cyan) -->
    <circle cx="30" cy="72" r="5.5" fill="#181A20" stroke="#8BE9FD" stroke-width="3.0"/>

    <!-- Hop 2: Intermediate router node (cyan) -->
    <circle cx="46" cy="58" r="4.5" fill="#8BE9FD"/>

    <!-- Hop 3: Intermediate router node (yellow latency accent) -->
    <circle cx="60" cy="64" r="4.5" fill="#F1FA8C"/>

    <!-- Hop 4: Destination reached node (emerald green) -->
    <circle cx="76" cy="38" r="6" fill="#50FA7B"/>

    <!-- Mini terminal prompt accent ">_" -->
    <path d="M30,35 L36,40 L30,45" fill="none" stroke="#50FA7B" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M39,45 L47,45" fill="none" stroke="#8BE9FD" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>
  </g>
</svg>
"##;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone)]
struct InstallOptions {
    install_dir: String,
    install_cli: bool,
    install_gui: bool,
    add_to_path: bool,
    start_menu_shortcut: bool,
    desktop_shortcut: bool,
    register_uninstaller: bool,
}

impl Default for InstallOptions {
    fn default() -> Self {
        Self {
            install_dir: default_install_dir().to_string_lossy().to_string(),
            install_cli: true,
            install_gui: true,
            add_to_path: true,
            start_menu_shortcut: true,
            desktop_shortcut: true,
            register_uninstaller: true,
        }
    }
}

#[derive(Clone, Copy)]
enum WizardStep {
    Configure,
    Installing,
    InstallDone { ok: bool },
    UninstallConfirm,
    Uninstalling,
    UninstallDone { ok: bool },
}

struct SetupApp {
    opts: InstallOptions,
    step: WizardStep,
    logs: Arc<Mutex<Vec<String>>>,
    done_flag: Arc<Mutex<Option<Result<(), String>>>>,
    launch_gui_after: bool,
}

impl SetupApp {
    fn new(uninstall_mode: bool, custom_dir: Option<String>) -> Self {
        let mut opts = InstallOptions::default();
        if let Some(dir) = custom_dir {
            opts.install_dir = dir;
        } else if uninstall_mode {
            if let Ok(exe) = std::env::current_exe() {
                if let Some(parent) = exe.parent() {
                    if parent.join(CLI_BIN_NAME).exists() || parent.join(GUI_BIN_NAME).exists() {
                        opts.install_dir = parent.to_string_lossy().to_string();
                    }
                }
            }
        }

        Self {
            opts,
            step: if uninstall_mode {
                WizardStep::UninstallConfirm
            } else {
                WizardStep::Configure
            },
            logs: Arc::new(Mutex::new(Vec::new())),
            done_flag: Arc::new(Mutex::new(None)),
            launch_gui_after: true,
        }
    }

    fn begin_install(&mut self) {
        self.step = WizardStep::Installing;
        if let Ok(mut l) = self.logs.lock() {
            l.clear();
        }
        if let Ok(mut d) = self.done_flag.lock() {
            *d = None;
        }

        let opts = self.opts.clone();
        let logs = Arc::clone(&self.logs);
        let done = Arc::clone(&self.done_flag);

        thread::spawn(move || {
            let res = run_install(&opts, |msg| {
                if let Ok(mut l) = logs.lock() {
                    l.push(msg.to_string());
                }
            });
            if let Err(ref e) = res {
                if let Ok(mut l) = logs.lock() {
                    l.push(format!("ERROR: {}", e));
                }
            }
            if let Ok(mut d) = done.lock() {
                *d = Some(res);
            }
        });
    }

    fn begin_uninstall(&mut self) {
        self.step = WizardStep::Uninstalling;
        if let Ok(mut l) = self.logs.lock() {
            l.clear();
        }
        if let Ok(mut d) = self.done_flag.lock() {
            *d = None;
        }

        let dir = PathBuf::from(self.opts.install_dir.trim());
        let logs = Arc::clone(&self.logs);
        let done = Arc::clone(&self.done_flag);

        thread::spawn(move || {
            let res = run_uninstall(&dir, |msg| {
                if let Ok(mut l) = logs.lock() {
                    l.push(msg.to_string());
                }
            });
            if let Err(ref e) = res {
                if let Ok(mut l) = logs.lock() {
                    l.push(format!("ERROR: {}", e));
                }
            }
            if let Ok(mut d) = done.lock() {
                *d = Some(res);
            }
        });
    }
}

impl eframe::App for SetupApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.set_visuals(egui::Visuals::dark());

        // Poll background worker completion
        if matches!(self.step, WizardStep::Installing | WizardStep::Uninstalling) {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
            let finished = self
                .done_flag
                .lock()
                .ok()
                .and_then(|d| d.as_ref().map(|r| r.is_ok()));
            if let Some(ok) = finished {
                self.step = match self.step {
                    WizardStep::Installing => WizardStep::InstallDone { ok },
                    WizardStep::Uninstalling => WizardStep::UninstallDone { ok },
                    other => other,
                };
            }
        }

        // Top Header Banner
        egui::TopBottomPanel::top("setup_header")
            .frame(
                egui::Frame::none()
                    .fill(Color32::from_rgb(24, 34, 48))
                    .inner_margin(egui::Margin::symmetric(18.0, 14.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(format!("mtr-rs Setup  v{}", VERSION))
                                .size(20.0)
                                .strong()
                                .color(Color32::WHITE),
                        );
                        ui.label(
                            RichText::new(format!(
                                "My Traceroute untuk {} — CLI/TUI & Desktop GUI",
                                PLATFORM_LABEL
                            ))
                            .small()
                            .color(Color32::from_rgb(175, 195, 220)),
                        );
                    });
                });
            });

        // Bottom Navigation Bar
        egui::TopBottomPanel::bottom("setup_footer")
            .frame(
                egui::Frame::side_top_panel(&ctx.style())
                    .inner_margin(egui::Margin::symmetric(16.0, 10.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    #[cfg(windows)]
                    let perm_note = "Instalasi per-user (tidak memerlukan Administrator)";
                    #[cfg(unix)]
                    let perm_note = "Instalasi per-user (tidak memerlukan root / sudo)";
                    ui.label(RichText::new(perm_note).small().weak());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        match self.step {
                            WizardStep::Configure => {
                                let can_install = (self.opts.install_cli || self.opts.install_gui)
                                    && !self.opts.install_dir.trim().is_empty();
                                let btn = egui::Button::new(
                                    RichText::new("Install").color(Color32::WHITE).strong(),
                                )
                                .fill(Color32::from_rgb(38, 145, 78));
                                if ui.add_enabled(can_install, btn).clicked() {
                                    self.begin_install();
                                }
                                if ui.button("Batal").clicked() {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                            WizardStep::Installing | WizardStep::Uninstalling => {
                                ui.spinner();
                                ui.label("Memproses...");
                            }
                            WizardStep::InstallDone { ok } => {
                                let finish_btn = egui::Button::new(
                                    RichText::new("Selesai").color(Color32::WHITE).strong(),
                                )
                                .fill(Color32::from_rgb(45, 120, 210));
                                if ui.add(finish_btn).clicked() {
                                    if ok && self.launch_gui_after && self.opts.install_gui {
                                        let gui_path = Path::new(self.opts.install_dir.trim())
                                            .join(GUI_BIN_NAME);
                                        if gui_path.exists() {
                                            let _ = Command::new(gui_path).spawn();
                                        }
                                    }
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                            WizardStep::UninstallConfirm => {
                                let uninst_btn = egui::Button::new(
                                    RichText::new("Uninstall").color(Color32::WHITE).strong(),
                                )
                                .fill(Color32::from_rgb(195, 55, 55));
                                if ui.add(uninst_btn).clicked() {
                                    self.begin_uninstall();
                                }
                                if ui.button("Batal").clicked() {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                            WizardStep::UninstallDone { .. } => {
                                if ui.button("Tutup").clicked() {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                        }
                    });
                });
            });

        // Main Content
        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(&ctx.style()).inner_margin(egui::Margin::same(18.0)))
            .show(ctx, |ui| match self.step {
                WizardStep::Configure => {
                    ui.label(RichText::new("Folder Instalasi").strong());
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [ui.available_width() - 80.0, 24.0],
                            egui::TextEdit::singleline(&mut self.opts.install_dir),
                        );
                        if ui.button("Default").clicked() {
                            self.opts.install_dir =
                                default_install_dir().to_string_lossy().to_string();
                        }
                    });

                    ui.add_space(14.0);
                    ui.label(RichText::new("Komponen yang Diinstal").strong());
                    ui.add_space(4.0);
                    #[cfg(windows)]
                    {
                        ui.checkbox(
                            &mut self.opts.install_cli,
                            "mtr-rs CLI / TUI (mtr-rs.exe) — untuk PowerShell & Command Prompt",
                        );
                        ui.checkbox(
                            &mut self.opts.install_gui,
                            "mtr-rs Desktop GUI (mtr-rs-gui.exe) — antarmuka grafis bergaya WinMTR",
                        );

                        ui.add_space(14.0);
                        ui.label(RichText::new("Integrasi Windows").strong());
                        ui.add_space(4.0);
                        ui.checkbox(
                            &mut self.opts.add_to_path,
                            "Tambahkan ke User PATH (agar perintah `mtr-rs` bisa dijalankan dari mana saja)",
                        );
                        ui.checkbox(
                            &mut self.opts.start_menu_shortcut,
                            "Buat shortcut di Start Menu",
                        );
                        ui.checkbox(
                            &mut self.opts.desktop_shortcut,
                            "Buat shortcut di Desktop (mtr-rs GUI)",
                        );
                        ui.checkbox(
                            &mut self.opts.register_uninstaller,
                            "Daftarkan di Windows Settings → Installed Apps (dengan Uninstaller)",
                        );
                    }
                    #[cfg(unix)]
                    {
                        ui.checkbox(
                            &mut self.opts.install_cli,
                            "mtr-rs CLI / TUI (mtr-rs) — untuk terminal Linux",
                        );
                        ui.checkbox(
                            &mut self.opts.install_gui,
                            "mtr-rs Desktop GUI (mtr-rs-gui) — antarmuka grafis native (X11/Wayland)",
                        );

                        ui.add_space(14.0);
                        ui.label(RichText::new("Integrasi Desktop Linux").strong());
                        ui.add_space(4.0);
                        ui.checkbox(
                            &mut self.opts.add_to_path,
                            "Buat symlink di ~/.local/bin (agar `mtr-rs` & `mtr-rs-gui` siap di terminal)",
                        );
                        ui.checkbox(
                            &mut self.opts.start_menu_shortcut,
                            "Buat launcher di Application Menu (~/.local/share/applications)",
                        );
                        ui.checkbox(
                            &mut self.opts.desktop_shortcut,
                            "Buat shortcut di Desktop (~/Desktop/mtr-rs-gui.desktop)",
                        );
                        ui.checkbox(
                            &mut self.opts.register_uninstaller,
                            "Pasang Uninstaller CLI (`mtr-rs-uninstall` di ~/.local/bin)",
                        );
                    }
                }
                WizardStep::Installing | WizardStep::Uninstalling => {
                    let title = if matches!(self.step, WizardStep::Installing) {
                        "Sedang menginstal mtr-rs..."
                    } else {
                        "Sedang menghapus instalasi mtr-rs..."
                    };
                    ui.label(RichText::new(title).size(15.0).strong());
                    ui.add_space(8.0);
                    draw_log_box(ui, &self.logs);
                }
                WizardStep::InstallDone { ok } => {
                    if ok {
                        ui.label(
                            RichText::new("✓ Instalasi mtr-rs berhasil!")
                                .size(16.0)
                                .strong()
                                .color(Color32::from_rgb(75, 200, 115)),
                        );
                        ui.add_space(6.0);
                        ui.label(format!("Lokasi instalasi: {}", self.opts.install_dir));
                        if self.opts.add_to_path {
                            ui.label(
                                RichText::new("Tips: Buka terminal baru untuk langsung menjalankan `mtr-rs 1.1.1.1`.")
                                    .small()
                                    .weak(),
                            );
                        }
                        if self.opts.install_gui {
                            ui.add_space(8.0);
                            ui.checkbox(
                                &mut self.launch_gui_after,
                                "Jalankan mtr-rs GUI setelah jendela ini ditutup",
                            );
                        }
                    } else {
                        ui.label(
                            RichText::new("✕ Instalasi gagal")
                                .size(16.0)
                                .strong()
                                .color(Color32::from_rgb(235, 85, 85)),
                        );
                    }
                    ui.add_space(10.0);
                    draw_log_box(ui, &self.logs);
                }
                WizardStep::UninstallConfirm => {
                    ui.label(
                        RichText::new("Hapus Instalasi mtr-rs?")
                            .size(16.0)
                            .strong(),
                    );
                    ui.add_space(8.0);
                    ui.label(format!(
                        "Ini akan menghapus file aplikasi di:\n{}",
                        self.opts.install_dir
                    ));
                    ui.add_space(6.0);
                    #[cfg(windows)]
                    let uninst_note = "Shortcut Start Menu/Desktop, entri User PATH, dan entri Installed Apps juga akan dibersihkan.";
                    #[cfg(unix)]
                    let uninst_note = "Symlink ~/.local/bin, launcher Application Menu, shortcut Desktop, dan ikon aplikasi juga akan dibersihkan.";
                    ui.label(RichText::new(uninst_note).small().weak());
                }
                WizardStep::UninstallDone { ok } => {
                    if ok {
                        ui.label(
                            RichText::new("✓ mtr-rs telah berhasil di-uninstall.")
                                .size(16.0)
                                .strong()
                                .color(Color32::from_rgb(75, 200, 115)),
                        );
                    } else {
                        ui.label(
                            RichText::new("✕ Uninstall selesai dengan beberapa peringatan.")
                                .size(16.0)
                                .strong()
                                .color(Color32::from_rgb(235, 180, 50)),
                        );
                    }
                    ui.add_space(10.0);
                    draw_log_box(ui, &self.logs);
                }
            });
    }
}

fn draw_log_box(ui: &mut egui::Ui, logs: &Arc<Mutex<Vec<String>>>) {
    let entries = logs.lock().map(|l| l.clone()).unwrap_or_default();
    egui::Frame::group(ui.style())
        .inner_margin(8.0)
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .max_height(210.0)
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for line in entries {
                        let col = if line.starts_with("ERROR") {
                            Color32::from_rgb(235, 85, 85)
                        } else {
                            ui.visuals().text_color()
                        };
                        ui.label(RichText::new(line).monospace().small().color(col));
                    }
                });
        });
}

#[cfg(windows)]
fn default_install_dir() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local_app_data).join("Programs").join(APP_NAME)
    } else if let Ok(profile) = std::env::var("USERPROFILE") {
        PathBuf::from(profile)
            .join("AppData")
            .join("Local")
            .join("Programs")
            .join(APP_NAME)
    } else {
        PathBuf::from(r"C:\mtr-rs")
    }
}

#[cfg(unix)]
fn home_dir() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

#[cfg(unix)]
fn xdg_data_home() -> PathBuf {
    std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".local").join("share"))
}

#[cfg(unix)]
fn default_install_dir() -> PathBuf {
    xdg_data_home().join(APP_NAME)
}

#[cfg(unix)]
fn linux_desktop_dir() -> PathBuf {
    if let Ok(out) = Command::new("xdg-user-dir").arg("DESKTOP").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return PathBuf::from(s);
            }
        }
    }
    home_dir().join("Desktop")
}

fn extract_gz(gz_bytes: &[u8], dest: &Path) -> io::Result<usize> {
    let mut decoder = GzDecoder::new(gz_bytes);
    let mut buf = Vec::new();
    decoder.read_to_end(&mut buf)?;
    #[cfg(unix)]
    {
        // Unlink existing binary first to avoid ETXTBSY ("Text file busy") when updating a running app
        if dest.exists() {
            let _ = fs::remove_file(dest);
        }
    }
    let mut out = File::create(dest)?;
    out.write_all(&buf)?;
    out.flush()?;
    #[cfg(unix)]
    {
        fs::set_permissions(dest, fs::Permissions::from_mode(0o755))?;
    }
    Ok(buf.len())
}

#[cfg(windows)]
fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

#[cfg(windows)]
fn run_powershell(script: &str) -> Result<(), String> {
    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]);
    cmd.creation_flags(CREATE_NO_WINDOW);

    let out = cmd
        .output()
        .map_err(|e| format!("Gagal menjalankan PowerShell: {}", e))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            format!("PowerShell keluar dengan status {}", out.status)
        } else {
            stderr
        })
    }
}

#[cfg(windows)]
fn run_install<F: Fn(&str)>(opts: &InstallOptions, log: F) -> Result<(), String> {
    let dir = PathBuf::from(opts.install_dir.trim());
    log(&format!("Membuat direktori {}...", dir.display()));
    fs::create_dir_all(&dir).map_err(|e| format!("Gagal membuat folder instalasi: {}", e))?;

    let mut total_kb = 0u64;

    if opts.install_cli {
        let cli_path = dir.join(CLI_BIN_NAME);
        log("Mengekstrak mtr-rs.exe (CLI/TUI)...");
        let sz = extract_gz(CLI_BIN_GZ, &cli_path)
            .map_err(|e| format!("Gagal menulis mtr-rs.exe: {}", e))?;
        total_kb += (sz as u64) / 1024;
    }

    if opts.install_gui {
        let gui_path = dir.join(GUI_BIN_NAME);
        log("Mengekstrak mtr-rs-gui.exe (Desktop GUI)...");
        let sz = extract_gz(GUI_BIN_GZ, &gui_path)
            .map_err(|e| format!("Gagal menulis mtr-rs-gui.exe: {}", e))?;
        total_kb += (sz as u64) / 1024;
    }

    let uninstaller_path = dir.join("uninstall.exe");
    if opts.register_uninstaller {
        if let Ok(cur_exe) = std::env::current_exe() {
            if cur_exe != uninstaller_path {
                log("Menyalin uninstaller (uninstall.exe)...");
                let _ = fs::copy(&cur_exe, &uninstaller_path);
                if let Ok(md) = fs::metadata(&uninstaller_path) {
                    total_kb += md.len() / 1024;
                }
            }
        }
    }

    let dir_str = ps_escape(&dir.to_string_lossy());
    let uninst_str = ps_escape(&uninstaller_path.to_string_lossy());
    let gui_str = ps_escape(&dir.join("mtr-rs-gui.exe").to_string_lossy());
    let cli_str = ps_escape(&dir.join("mtr-rs.exe").to_string_lossy());

    if opts.add_to_path {
        log("Menambahkan folder instalasi ke User PATH...");
        let script = format!(
            r#"$target = '{dir}'
$cur = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($null -eq $cur) {{ $cur = '' }}
$parts = $cur -split ';' | Where-Object {{ $_.Trim() -ne '' }}
$exists = $parts | Where-Object {{ $_.TrimEnd('\') -ieq $target.TrimEnd('\') }}
if (-not $exists) {{
    $newPath = ($parts + $target) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
}}"#,
            dir = dir_str
        );
        run_powershell(&script)?;
    }

    if opts.start_menu_shortcut {
        log("Membuat shortcut Start Menu...");
        let mut sc_script = format!(
            r#"$sm = Join-Path ([Environment]::GetFolderPath('Programs')) '{app}'
New-Item -ItemType Directory -Force -Path $sm | Out-Null
$ws = New-Object -ComObject WScript.Shell
"#,
            app = APP_NAME
        );
        if opts.install_gui {
            sc_script.push_str(&format!(
                r#"$s = $ws.CreateShortcut((Join-Path $sm 'mtr-rs GUI.lnk'))
$s.TargetPath = '{gui}'
$s.WorkingDirectory = '{dir}'
$s.Description = 'My Traceroute (mtr-rs) Desktop GUI'
$s.Save()
"#,
                gui = gui_str,
                dir = dir_str
            ));
        }
        if opts.install_cli {
            sc_script.push_str(&format!(
                r#"$s = $ws.CreateShortcut((Join-Path $sm 'mtr-rs CLI.lnk'))
$s.TargetPath = '{cli}'
$s.WorkingDirectory = '{dir}'
$s.Description = 'My Traceroute (mtr-rs) CLI/TUI'
$s.Save()
"#,
                cli = cli_str,
                dir = dir_str
            ));
        }
        if opts.register_uninstaller {
            sc_script.push_str(&format!(
                r#"$s = $ws.CreateShortcut((Join-Path $sm 'Uninstall mtr-rs.lnk'))
$s.TargetPath = '{uninst}'
$s.Arguments = '--uninstall'
$s.WorkingDirectory = '{dir}'
$s.Save()
"#,
                uninst = uninst_str,
                dir = dir_str
            ));
        }
        run_powershell(&sc_script)?;
    }

    if opts.desktop_shortcut && opts.install_gui {
        log("Membuat shortcut Desktop...");
        let script = format!(
            r#"$desk = [Environment]::GetFolderPath('Desktop')
$ws = New-Object -ComObject WScript.Shell
$s = $ws.CreateShortcut((Join-Path $desk 'mtr-rs GUI.lnk'))
$s.TargetPath = '{gui}'
$s.WorkingDirectory = '{dir}'
$s.Description = 'My Traceroute (mtr-rs) Desktop GUI'
$s.Save()"#,
            gui = gui_str,
            dir = dir_str
        );
        run_powershell(&script)?;
    }

    if opts.register_uninstaller {
        log("Mendaftarkan entri Installed Apps di Registry...");
        let icon_target = if opts.install_gui { &gui_str } else { &cli_str };
        let script = format!(
            r#"$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{app}'
New-Item -Path $key -Force | Out-Null
New-ItemProperty -Path $key -Name 'DisplayName' -Value 'mtr-rs (My Traceroute)' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $key -Name 'DisplayVersion' -Value '{ver}' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $key -Name 'Publisher' -Value '{pub}' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $key -Name 'InstallLocation' -Value '{dir}' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $key -Name 'DisplayIcon' -Value '{icon}' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $key -Name 'UninstallString' -Value '"{uninst}" --uninstall' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $key -Name 'QuietUninstallString' -Value '"{uninst}" --uninstall --silent' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $key -Name 'EstimatedSize' -Value {size} -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $key -Name 'NoModify' -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $key -Name 'NoRepair' -Value 1 -PropertyType DWord -Force | Out-Null"#,
            app = APP_NAME,
            ver = VERSION,
            pub = PUBLISHER,
            dir = dir_str,
            icon = icon_target,
            uninst = uninst_str,
            size = total_kb.max(1024),
        );
        run_powershell(&script)?;
    }

    log("Selesai! Semua komponen berhasil diinstal.");
    Ok(())
}

#[cfg(windows)]
fn run_uninstall<F: Fn(&str)>(dir: &Path, log: F) -> Result<(), String> {
    let dir_str = ps_escape(&dir.to_string_lossy());

    log("Menghapus entri User PATH...");
    let path_script = format!(
        r#"$target = '{dir}'
$cur = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($null -ne $cur) {{
    $parts = $cur -split ';' | Where-Object {{ $_.Trim() -ne '' -and ($_.TrimEnd('\') -ine $target.TrimEnd('\')) }}
    [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'User')
}}"#,
        dir = dir_str
    );
    let _ = run_powershell(&path_script);

    log("Menghapus shortcut Start Menu & Desktop...");
    let sc_script = format!(
        r#"$sm = Join-Path ([Environment]::GetFolderPath('Programs')) '{app}'
if (Test-Path $sm) {{ Remove-Item -Recurse -Force $sm }}
$desk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'mtr-rs GUI.lnk'
if (Test-Path $desk) {{ Remove-Item -Force $desk }}
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{app}'
if (Test-Path $key) {{ Remove-Item -Recurse -Force $key }}"#,
        app = APP_NAME
    );
    let _ = run_powershell(&sc_script);

    log("Menghapus file binary...");
    for fname in ["mtr-rs.exe", "mtr-rs-gui.exe"] {
        let p = dir.join(fname);
        if p.exists() {
            let _ = fs::remove_file(&p);
        }
    }

    // Schedule removal of uninstall.exe and the install directory after this process exits
    if dir.exists() {
        let mut cmd = Command::new("cmd");
        cmd.args([
            "/C",
            &format!(
                "ping 127.0.0.1 -n 3 >nul & rmdir /S /Q \"{}\"",
                dir.display()
            ),
        ]);
        cmd.creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.spawn();
    }

    log("Uninstall selesai.");
    Ok(())
}

#[cfg(unix)]
fn create_symlink_force(target: &Path, link: &Path) -> io::Result<()> {
    if link.symlink_metadata().is_ok() {
        let _ = fs::remove_file(link);
    }
    std::os::unix::fs::symlink(target, link)
}

#[cfg(unix)]
fn build_gui_desktop_entry(gui_path: &Path) -> String {
    format!(
        "[Desktop Entry]\n\
Type=Application\n\
Version=1.0\n\
Name=mtr-rs GUI\n\
GenericName=Network Traceroute Diagnostic\n\
Comment=My Traceroute (mtr-rs) Desktop GUI\n\
Exec=\"{gui}\" %u\n\
Icon=mtr-rs\n\
Terminal=false\n\
Categories=Network;System;Utility;\n\
Keywords=mtr;traceroute;ping;network;icmp;\n\
StartupNotify=true\n\
StartupWMClass=mtr-rs-gui\n",
        gui = gui_path.display()
    )
}

#[cfg(unix)]
fn run_install<F: Fn(&str)>(opts: &InstallOptions, log: F) -> Result<(), String> {
    let dir = PathBuf::from(opts.install_dir.trim());
    log(&format!("Membuat direktori {}...", dir.display()));
    fs::create_dir_all(&dir).map_err(|e| format!("Gagal membuat folder instalasi: {}", e))?;

    let cli_path = dir.join(CLI_BIN_NAME);
    let gui_path = dir.join(GUI_BIN_NAME);
    let uninst_path = dir.join("mtr-rs-uninstall");

    if opts.install_cli {
        log("Mengekstrak mtr-rs (CLI/TUI)...");
        extract_gz(CLI_BIN_GZ, &cli_path)
            .map_err(|e| format!("Gagal menulis mtr-rs: {}", e))?;
    }

    if opts.install_gui {
        log("Mengekstrak mtr-rs-gui (Desktop GUI)...");
        extract_gz(GUI_BIN_GZ, &gui_path)
            .map_err(|e| format!("Gagal menulis mtr-rs-gui: {}", e))?;
    }

    if opts.register_uninstaller {
        if let Ok(cur_exe) = std::env::current_exe() {
            if cur_exe != uninst_path {
                log("Menyalin uninstaller (mtr-rs-uninstall)...");
                fs::copy(&cur_exe, &uninst_path)
                    .map_err(|e| format!("Gagal menyalin uninstaller: {}", e))?;
                let _ = fs::set_permissions(&uninst_path, fs::Permissions::from_mode(0o755));
            }
        }
    }

    if opts.add_to_path {
        let local_bin = home_dir().join(".local").join("bin");
        log(&format!("Membuat symlink di {}...", local_bin.display()));
        fs::create_dir_all(&local_bin)
            .map_err(|e| format!("Gagal membuat {}: {}", local_bin.display(), e))?;

        if opts.install_cli {
            create_symlink_force(&cli_path, &local_bin.join("mtr-rs"))
                .map_err(|e| format!("Gagal membuat symlink mtr-rs: {}", e))?;
        }
        if opts.install_gui {
            create_symlink_force(&gui_path, &local_bin.join("mtr-rs-gui"))
                .map_err(|e| format!("Gagal membuat symlink mtr-rs-gui: {}", e))?;
        }
        if opts.register_uninstaller && uninst_path.exists() {
            create_symlink_force(&uninst_path, &local_bin.join("mtr-rs-uninstall"))
                .map_err(|e| format!("Gagal membuat symlink mtr-rs-uninstall: {}", e))?;
        }
    }

    let data_home = xdg_data_home();

    if opts.start_menu_shortcut || opts.desktop_shortcut {
        let icon_dir = data_home
            .join("icons")
            .join("hicolor")
            .join("scalable")
            .join("apps");
        if fs::create_dir_all(&icon_dir).is_ok() {
            let icon_path = icon_dir.join("mtr-rs.svg");
            log(&format!("Memasang ikon aplikasi ({})...", icon_path.display()));
            let _ = fs::write(&icon_path, APP_ICON_SVG);
        }
    }

    if opts.start_menu_shortcut {
        let apps_dir = data_home.join("applications");
        fs::create_dir_all(&apps_dir)
            .map_err(|e| format!("Gagal membuat {}: {}", apps_dir.display(), e))?;

        // Ensure any previous uninstall desktop entry is removed
        let old_uninst_desktop = apps_dir.join("mtr-rs-uninstall.desktop");
        if old_uninst_desktop.exists() {
            let _ = fs::remove_file(&old_uninst_desktop);
        }

        if opts.install_gui {
            let desktop_file = apps_dir.join("mtr-rs-gui.desktop");
            log(&format!(
                "Membuat Application Menu launcher ({})...",
                desktop_file.display()
            ));
            let content = build_gui_desktop_entry(&gui_path);
            fs::write(&desktop_file, content)
                .map_err(|e| format!("Gagal menulis {}: {}", desktop_file.display(), e))?;
        }

        let _ = Command::new("update-desktop-database").arg(&apps_dir).status();
    }

    if opts.desktop_shortcut && opts.install_gui {
        let desktop_dir = linux_desktop_dir();
        if desktop_dir.exists() || fs::create_dir_all(&desktop_dir).is_ok() {
            let desktop_file = desktop_dir.join("mtr-rs-gui.desktop");
            log(&format!(
                "Membuat shortcut Desktop ({})...",
                desktop_file.display()
            ));
            let content = build_gui_desktop_entry(&gui_path);
            if fs::write(&desktop_file, content).is_ok() {
                let _ = fs::set_permissions(&desktop_file, fs::Permissions::from_mode(0o755));
                let _ = Command::new("gio")
                    .args(["set", &desktop_file.to_string_lossy(), "metadata::trusted", "true"])
                    .status();
            }
        }
    }

    log("Selesai! Semua komponen berhasil diinstal.");
    Ok(())
}

#[cfg(unix)]
fn run_uninstall<F: Fn(&str)>(dir: &Path, log: F) -> Result<(), String> {
    let local_bin = home_dir().join(".local").join("bin");
    log(&format!("Menghapus symlink di {}...", local_bin.display()));
    for name in ["mtr-rs", "mtr-rs-gui", "mtr-rs-uninstall"] {
        let p = local_bin.join(name);
        if p.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&p);
        }
    }

    let data_home = xdg_data_home();
    let apps_dir = data_home.join("applications");
    log("Menghapus launcher Application Menu, Desktop, & ikon...");
    for f in [
        apps_dir.join("mtr-rs-gui.desktop"),
        apps_dir.join("mtr-rs-uninstall.desktop"),
        linux_desktop_dir().join("mtr-rs-gui.desktop"),
        data_home
            .join("icons")
            .join("hicolor")
            .join("scalable")
            .join("apps")
            .join("mtr-rs.svg"),
    ] {
        if f.exists() {
            let _ = fs::remove_file(&f);
        }
    }
    let _ = Command::new("update-desktop-database").arg(&apps_dir).status();

    log(&format!("Menghapus direktori instalasi {}...", dir.display()));
    if dir.exists() {
        let _ = fs::remove_dir_all(dir);
    }

    log("Uninstall selesai.");
    Ok(())
}

fn main() -> eframe::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let desktop = std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .to_ascii_uppercase();
        if std::env::var_os("WINIT_UNIX_BACKEND").is_none()
            && std::env::var_os("DISPLAY").is_some()
            && desktop.contains("GNOME")
        {
            std::env::set_var("WINIT_UNIX_BACKEND", "x11");
        }
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    let exe_name_uninstall = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()))
        .map(|n| n.starts_with("uninstall") || n.contains("uninstall"))
        .unwrap_or(false);

    let uninstall_mode = exe_name_uninstall
        || args.iter().any(|a| a.eq_ignore_ascii_case("--uninstall") || a.eq_ignore_ascii_case("/U"));
    let silent = args
        .iter()
        .any(|a| a.eq_ignore_ascii_case("--silent") || a.eq_ignore_ascii_case("/S"));

    let custom_dir = args
        .iter()
        .position(|a| a.eq_ignore_ascii_case("--dir"))
        .and_then(|i| args.get(i + 1))
        .cloned();

    if silent {
        if uninstall_mode {
            let dir = custom_dir
                .map(PathBuf::from)
                .unwrap_or_else(default_install_dir);
            let _ = run_uninstall(&dir, |_| {});
        } else {
            let mut opts = InstallOptions::default();
            if let Some(d) = custom_dir {
                opts.install_dir = d;
            }
            if let Err(e) = run_install(&opts, |_| {}) {
                eprintln!("mtr-rs-setup error: {}", e);
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_app_id("mtr-rs-gui")
        .with_title(if uninstall_mode {
            format!("Uninstall mtr-rs v{}", VERSION)
        } else {
            format!("mtr-rs Setup v{}", VERSION)
        })
        .with_inner_size([560.0, 440.0])
        .with_resizable(false);
    if let Some(app_icon) = icon::load_app_icon() {
        viewport = viewport.with_icon(app_icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "mtr-rs-gui",
        options,
        Box::new(move |_cc| Ok(Box::new(SetupApp::new(uninstall_mode, custom_dir)))),
    )
}
