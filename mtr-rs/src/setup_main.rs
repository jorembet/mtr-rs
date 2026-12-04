#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

use eframe::egui::{self, Color32, RichText};
use flate2::read::GzDecoder;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const APP_NAME: &str = "mtr-rs";
const PUBLISHER: &str = "mtr-rs";

const CLI_EXE_GZ: &[u8] = include_bytes!("../target/release/mtr-rs.exe.gz");
const GUI_EXE_GZ: &[u8] = include_bytes!("../target/release/mtr-rs-gui.exe.gz");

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
                    if parent.join("mtr-rs.exe").exists() || parent.join("mtr-rs-gui.exe").exists()
                    {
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
                            RichText::new("My Traceroute untuk Windows — CLI/TUI & Desktop GUI")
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
                    ui.label(
                        RichText::new("Instalasi per-user (tidak memerlukan Administrator)")
                            .small()
                            .weak(),
                    );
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
                                            .join("mtr-rs-gui.exe");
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
                    ui.label(
                        RichText::new("Shortcut Start Menu/Desktop, entri User PATH, dan entri Installed Apps juga akan dibersihkan.")
                            .small()
                            .weak(),
                    );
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

fn default_install_dir() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local_app_data).join("Programs").join(APP_NAME)
    } else if let Ok(profile) = std::env::var("USERPROFILE") {
        PathBuf::from(profile).join("AppData").join("Local").join("Programs").join(APP_NAME)
    } else {
        PathBuf::from(r"C:\mtr-rs")
    }
}

fn extract_gz(gz_bytes: &[u8], dest: &Path) -> io::Result<usize> {
    let mut decoder = GzDecoder::new(gz_bytes);
    let mut buf = Vec::new();
    decoder.read_to_end(&mut buf)?;
    let mut out = File::create(dest)?;
    out.write_all(&buf)?;
    out.flush()?;
    Ok(buf.len())
}

fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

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
    #[cfg(windows)]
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

fn run_install<F: Fn(&str)>(opts: &InstallOptions, log: F) -> Result<(), String> {
    let dir = PathBuf::from(opts.install_dir.trim());
    log(&format!("Membuat direktori {}...", dir.display()));
    fs::create_dir_all(&dir).map_err(|e| format!("Gagal membuat folder instalasi: {}", e))?;

    let mut total_kb = 0u64;

    if opts.install_cli {
        let cli_path = dir.join("mtr-rs.exe");
        log("Mengekstrak mtr-rs.exe (CLI/TUI)...");
        let sz = extract_gz(CLI_EXE_GZ, &cli_path)
            .map_err(|e| format!("Gagal menulis mtr-rs.exe: {}", e))?;
        total_kb += (sz as u64) / 1024;
    }

    if opts.install_gui {
        let gui_path = dir.join("mtr-rs-gui.exe");
        log("Mengekstrak mtr-rs-gui.exe (Desktop GUI)...");
        let sz = extract_gz(GUI_EXE_GZ, &gui_path)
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
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.spawn();
    }

    log("Uninstall selesai.");
    Ok(())
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let exe_name_uninstall = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()))
        .map(|n| n.starts_with("uninstall"))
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

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(if uninstall_mode {
                format!("Uninstall mtr-rs v{}", VERSION)
            } else {
                format!("mtr-rs Setup v{}", VERSION)
            })
            .with_inner_size([560.0, 440.0])
            .with_resizable(false),
        ..Default::default()
    };

    eframe::run_native(
        "mtr-rs Setup",
        options,
        Box::new(move |_cc| Ok(Box::new(SetupApp::new(uninstall_mode, custom_dir)))),
    )
}
