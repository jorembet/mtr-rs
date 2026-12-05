# mtr-rs

![Version](https://img.shields.io/badge/version-0.2.0-blue)
![Language](https://img.shields.io/badge/rust-2021-orange?logo=rust)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20Android-brightgreen)

**My Traceroute (MTR)** lintas platform yang cepat dan ringan, ditulis dengan **Rust** — tersedia dalam bentuk **CLI / TUI**, **Desktop GUI (Linux & Windows)**, **Installer Wizard (Linux & Windows)**, **Android Termux**, dan **Android Native APK (Rust JNI + Jetpack Compose)**.
<img src=mtr-rs.png>
---

## Daftar Isi

- [Fitur Utama](#fitur-utama)
- [Dukungan Platform & Backend](#dukungan-platform--backend)
- [Binary Siap Pakai](#binary-siap-pakai)
- [Struktur Repositori](#struktur-repositori)
- [Panduan Penggunaan](#panduan-penggunaan)
  - [CLI & TUI](#cli--tui)
  - [Opsi Baris Perintah (Flags)](#opsi-baris-perintah-flags)
  - [Shortcut Keyboard (Mode TUI)](#shortcut-keyboard-mode-tui)
  - [Kustomisasi Kolom Statistik (`o`)](#kustomisasi-kolom-statistik-o)
  - [Desktop GUI & Installer (Linux & Windows)](#desktop-gui--installer-linux--windows)
  - [Raspberry Pi & Linux ARM (`arm64` / `armv7` / `armv6`)](#raspberry-pi--linux-arm-arm64--armv7--armv6)
  - [Android APK](#android-apk)
- [Cara Build dari Source](#cara-build-dari-source)
- [Arsitektur Singkat](#arsitektur-singkat)
- [Troubleshooting & Catatan Teknis](#troubleshooting--catatan-teknis)

---

## Fitur Utama

- **Probing Multi-Backend IPv4 & IPv6**:
  - **Linux / Android**: Otomatis mencoba `raw-icmp` → `dgram-icmp` (`IP_RECVERR`, **tanpa root**) → fallback `ping`.
  - **Windows**: Native `iphlpapi.dll` (`IcmpSendEcho` / `Icmp6SendEcho2`, **tanpa Administrator**) → fallback `ping.exe`.
- **Statistik Jaringan Lengkap & Akurat**:
  - Menghitung `Loss%`, `Snt`, `Rcv`, `Drop`, `Last`, `Avg`, `Best`, `Wrst`, `StDev` (menggunakan algoritma Welford), serta metrik jitter (`Jttr`, `Javg`, `Jmax`).
- **Reverse DNS & ASN Lookup (`-z`)**:
  - Resolusi PTR/hostname secara asinkron dengan cache lokal agar tidak menghambat probing.
  - Tampilkan hostname dan alamat IP bersamaan (`-b` / `--show-ips`).
  - Lookup nomor Autonomous System (ASN) per hop via **Team Cymru Bulk WHOIS TCP**.
- **Antarmuka TUI Klasik (`mtr-rs`)**:
  - 3 mode tampilan: **Numeric**, **History**, dan **Latency Bar**.
  - Kustomisasi urutan & kolom statistik secara langsung (`o`), pause/resume (`p`), reset (`r`), dan scroll hop.
  - Mode **Report non-interaktif** (`-r` / `-w`) untuk skrip, logging, atau otomatisasi.
  - Mode **Prompt Interaktif** otomatis jika dijalankan tanpa argumen target.
- **DNS Lookup (`dig`) Lengkap (Pure Rust & Kotlin RFC 1035/EDNS0)**:
  - Tersedia di **CLI (`mtr-rs dig ...`)**, **Desktop GUI (tab `DNS Lookup (dig)`)**, dan **Android APK (tab `DNS / DIG`)** tanpa bergantung pada binary `dig` eksternal.
  - Mendukung tipe record lengkap: `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SOA`, `PTR`, `SRV`, `CAA`, `NAPTR`, `DS`, `DNSKEY`, `TLSA`, `HTTPS`, `ANY`.
  - Mendukung custom `@server` & `-p <port>`, Reverse DNS (`-x`), `+tcp` (plus fallback TCP otomatis saat truncated), `+trace` (delegasi dari Root Servers), `+dnssec` (EDNS0 DO bit), `+short`, `+ttlunits`, `+norecurse`, dan ekspor/copy output.
- **Port & Service Scanner (`nmap`) (Pure Rust & Kotlin, Tanpa Root)**:
  - Tersedia di **CLI (`mtr-rs nmap ...`)**, **Desktop GUI (tab `Port Scan (nmap)`)**, dan **Android APK (tab `NMAP`)** tanpa bergantung pada binary `nmap` eksternal.
  - Mendukung target tunggal, CIDR (`/20`–`/32`), rentang IP (`192.168.1.1-50`), TCP Connect scan (`-sT`), Host Discovery (`-sn`), Service & Banner Grabbing (`-sV`), timing template (`-T0`..`-T5`), `-F` / `--top-ports` / `-p`, `--open`, serta ekspor `-oN` / `-oJ` / `-oG`.
- **Desktop GUI (`mtr-rs-gui`) — Linux & Windows**:
  - Aplikasi grafis native ringan berbasis `eframe` (`egui`) (X11/Wayland di Linux, native OpenGL di Windows) dengan dukungan **Dark / Light Mode**.
  - Pilihan tampilan **Table**, **Bars**, dan **History**, daftar target terbaru (*recent targets*), pengaturan IPv4/IPv6, interval, max TTL, dan timeout.
  - Ekspor hasil cepat lewat tombol **Copy CSV** dan **Copy TXT**.
- **Installer Wizard (`mtr-rs-setup`) — Linux & Windows**:
  - Installer mandiri (*self-contained*) berbasis GUI yang membundel CLI dan Desktop GUI (terkompresi gzip), serta mendukung mode `--silent` dan `--uninstall`.
  - **Linux (`mtr-rs-setup-linux-x86_64`)**: Instalasi per-user tanpa `sudo` ke `~/.local/share/mtr-rs`, symlink ke `~/.local/bin`, launcher Application Menu (`.desktop`), ikon SVG, shortcut Desktop, dan uninstaller (`mtr-rs-uninstall`).
  - **Windows (`mtr-rs-setup.exe`)**: Instalasi per-user tanpa Administrator, opsi penambahan ke User `PATH`, shortcut Start Menu & Desktop, serta registrasi Uninstaller di Windows Settings.
- **Android Native APK (`mtr-android/`)**:
  - Engine inti **Rust (`libmtr_core.so` via JNI)** dipadukan dengan UI **Jetpack Compose (Material 3)** bergaya terminal klasik MTR.
  - Mendukung Android 7.0+ (`minSdk 24`, `targetSdk 34`), kontrol `Start/Stop`, `Pause/Resume`, `Reset`, pemilihan mode `Auto / IPv4 / IPv6`, serta penyimpanan riwayat host/IP dan preferensi secara persisten.

---

## Dukungan Platform & Backend

| Platform | Varian | Backend Probing | Hak Akses |
|---|---|---|---|
| **Linux** (`x86_64`) | CLI / TUI (`mtr-rs-linux-x86_64`), GUI (`mtr-rs-gui-linux-x86_64`), Installer (`mtr-rs-setup-linux-x86_64`) | `raw-icmp` → `dgram-icmp` (`IP_RECVERR`) → `ping` | Tanpa root (`dgram-icmp` / `ping`), atau root (`raw-icmp`) |
| **Linux ARM / Raspberry Pi** (`arm64`, `armv7`, `armv6`) | CLI / TUI static musl (`mtr-rs-linux-arm64`, `mtr-rs-linux-armv7`, `mtr-rs-linux-armv6`) | `raw-icmp` → `dgram-icmp` (`IP_RECVERR`) → `ping` | Tanpa root (`dgram-icmp` / `ping`), atau root (`raw-icmp`) |
| **Windows** (`x86_64`) | CLI / TUI (`mtr-rs.exe`), GUI (`mtr-rs-gui.exe`), Installer (`mtr-rs-setup.exe`) | Native `iphlpapi.dll` (`IcmpSendEcho` / `Icmp6SendEcho2`) → `ping.exe` | **Tanpa Administrator** |
| **Android (Termux)** (`arm64`) | CLI / TUI (`mtr-rs-android-arm64`) | `raw-icmp` → `dgram-icmp` → `ping` | Tanpa root atau root |
| **Android (APK)** (`arm64-v8a`, `armeabi-v7a`, `x86_64`) | Native App (`mtr-rs-release.apk`) | Rust JNI (`libmtr_core.so`): `dgram-icmp` (`IP_RECVERR`) → `ping` | **Tanpa root** |

---

## Binary Siap Pakai

File release yang tersedia di direktori root repositori:

| File | Platform | Deskripsi |
|---|---|---|
| `mtr-rs-linux-x86_64` | Linux x86_64 | Binary CLI & TUI untuk Linux |
| `mtr-rs-linux-arm64` | Linux ARM64 (static musl) | Binary CLI & TUI untuk Raspberry Pi 3/4/5 (64-bit) & Linux ARM64 |
| `mtr-rs-linux-armv7` | Linux ARMv7 (static musl) | Binary CLI & TUI untuk Raspberry Pi 2/3/4/Zero 2 W (32-bit) |
| `mtr-rs-linux-armv6` | Linux ARMv6 (static musl) | Binary CLI & TUI untuk Raspberry Pi 1 / Zero / Zero W (32-bit) |
| `mtr-rs-gui-linux-x86_64` | Linux x86_64 | Aplikasi Desktop GUI Linux (`egui`, X11/Wayland) |
| `mtr-rs-setup-linux-x86_64` | Linux x86_64 | Linux Installer & Uninstaller Wizard (CLI + GUI + `.desktop` + ikon) |
| `mtr-rs-windows-x86_64.exe` | Windows x86_64 | Binary CLI & TUI hasil cross-compile |
| `mtr-rs.exe` | Windows x86_64 | Binary CLI & TUI Windows |
| `mtr-rs-gui.exe` | Windows x86_64 | Aplikasi Desktop GUI Windows (`egui`) |
| `mtr-rs-setup.exe` | Windows x86_64 | Windows Installer Wizard (CLI + GUI + PATH + Shortcut) |
| `mtr-rs-android-arm64` | Android ARM64 | Binary CLI & TUI untuk Termux |
| `mtr-rs-release.apk` | Android 7.0+ | Signed Release APK (Rust JNI + Jetpack Compose) |

---

## Struktur Repositori

```text
.
├── mtr-rs/                         # Crate Rust utama (CLI/TUI, Desktop GUI, Windows Setup)
│   ├── src/
│   │   ├── main.rs                 # Entry point CLI/TUI, subcommand dig, & report mode
│   │   ├── dig.rs                  # Engine DNS Lookup (dig) Pure Rust RFC 1035/EDNS0
│   │   ├── nmap.rs                 # Engine TCP Port & Service Scanner (nmap) Pure Rust
│   │   ├── ui.rs                   # Antarmuka terminal interaktif (crossterm)
│   │   ├── gui_main.rs             # Entry point Desktop GUI (MTR + Dig, eframe/egui)
│   │   ├── icon.rs                 # Embedded RGBA window icon (X11/Wayland/Windows)
│   │   ├── setup_main.rs           # Entry point Installer & Uninstaller Wizard (Linux & Windows)
│   │   ├── probe.rs                # Abstraksi konfigurasi & dispatch backend probing
│   │   ├── probe_unix.rs           # Implementasi raw-icmp, dgram-icmp, & ping (Linux/Android)
│   │   ├── probe_windows.rs        # Implementasi iphlpapi.dll & ping.exe (Windows)
│   │   ├── stats.rs                # Kalkulasi RTT/jitter/Welford StDev & DNS cache asinkron
│   │   └── asn.rs                  # Lookup ASN via Team Cymru Bulk WHOIS TCP
│   ├── .github/workflows/          # GitHub Actions CI untuk build Linux & Windows
│   ├── install.sh                  # Script build & install CLI lokal untuk Linux / Termux
│   ├── install.ps1                 # Script build & install CLI lokal untuk Windows (PowerShell)
│   ├── build-linux.sh              # Script build CLI + GUI + Installer di Linux
│   ├── build-arm-linux.sh          # Script cross-compile CLI/TUI Linux ARM64/ARMv7/ARMv6 (musl)
│   ├── build-windows.ps1           # Script build CLI + GUI + Installer di Windows
│   └── build-windows-from-linux.sh # Script cross-compile Windows dari Linux (mingw-w64)
├── mtr-android/                    # Proyek Android APK (Kotlin + Jetpack Compose + Rust JNI)
│   ├── app/                        # Modul aplikasi Android (MainActivity, MtrBridge, jniLibs)
│   ├── rust-core/                  # Crate Rust native library (libmtr_core.so)
│   ├── build-rust-ndk.sh           # Script compile libmtr_core.so dengan cargo-ndk
│   └── build-release.sh            # Script build & signing release APK
└── README.md
```

---

## Panduan Penggunaan

### CLI & TUI

```bash
# 1. Mode TUI interaktif
./mtr-rs-linux-x86_64 fb.com

# 2. TUI dengan ASN Lookup (-z) dan tampilkan Hostname + IP (-b)
./mtr-rs-linux-x86_64 -z -b fb.com

# 3. Paksa IPv4 (-4) atau IPv6 (-6) tanpa Reverse DNS (-n)
./mtr-rs-linux-x86_64 -4 -n 1.1.1.1
./mtr-rs-linux-x86_64 -6 google.com

# 4. Report mode non-interaktif (5 siklus, format lebar)
./mtr-rs-linux-x86_64 -r -w -z -b -c 5 1.1.1.1

# 5. Atur interval (0.5 dtk), max hop (20), dan timeout (1.5 dtk)
./mtr-rs-linux-x86_64 -i 0.5 -m 20 -t 1.5 cloudflare.com

# 6. Paksa backend tertentu (khusus Linux / Android)
./mtr-rs-linux-x86_64 --backend dgram 8.8.8.8

# 7. Mode prompt interaktif (tanpa argumen — cocok saat double-click di Windows)
./mtr-rs.exe

# 8. DNS Lookup (dig) lengkap (tanpa butuh binary dig eksternal)
./mtr-rs-linux-x86_64 dig google.com
./mtr-rs-linux-x86_64 dig @1.1.1.1 cloudflare.com MX +short
./mtr-rs-linux-x86_64 dig -x 8.8.8.8 +short
./mtr-rs-linux-x86_64 dig example.com AAAA +tcp +dnssec
./mtr-rs-linux-x86_64 dig github.com +trace

# 9. Port & Service Scanner (nmap, tanpa butuh binary nmap eksternal / root)
./mtr-rs-linux-x86_64 nmap 1.1.1.1
./mtr-rs-linux-x86_64 nmap -sV -p 22,80,443,8080 example.com
./mtr-rs-linux-x86_64 nmap -F --open 192.168.1.1
./mtr-rs-linux-x86_64 nmap -sn 192.168.1.0/24

# 10. TCP Port Accessibility Test (`tcp` / `tcp6`, default port 80 jika port tidak ditulis)
./mtr-rs-linux-x86_64 tcp 103.250.11.168:22020
./mtr-rs-linux-x86_64 tcp [2607:f8b0::2]:80
./mtr-rs-linux-x86_64 tcp example.com:443
./mtr-rs-linux-x86_64 tcp example.com
./mtr-rs-linux-x86_64 tcp6 google.com:443

# 11. TCP Traceroute / TCP MTR (tanpa root, otomatis aktif untuk format host:port atau -T -P)
./mtr-rs-linux-x86_64 103.250.11.168:22020
./mtr-rs-linux-x86_64 -T -P 22020 103.250.11.168
./mtr-rs-linux-x86_64 -r -c 5 103.250.11.168:22020
```

### Opsi Baris Perintah (Flags)

| Flag | Panjang | Default | Keterangan |
|---|---|---|---|
| `-4` | — | auto | Paksa probing menggunakan IPv4 saja |
| `-6` | — | auto | Paksa probing menggunakan IPv6 saja |
| `-n` | `--no-dns` | `false` | Nonaktifkan Reverse DNS (tampilkan IP numerik saja) |
| `-b` | `--show-ips` | `false` | Tampilkan hostname dan alamat IP secara bersamaan |
| `-z` | `--aslookup` | `false` | Tampilkan nomor Autonomous System (AS) di setiap hop |
| `-r` | `--report` | `false` | Jalankan mode report non-interaktif lalu keluar |
| `-w` | `--report-wide` | `false` | Mode report lebar tanpa memotong nama hostname |
| `-c <N>` | `--report-cycles <N>` | `10` | Jumlah siklus probe pada mode report |
| `-i <SEC>` | `--interval <SEC>` | `1.0` | Jeda antar siklus probe dalam detik (`0.1` – `60.0`) |
| `-m <TTL>` | `--max-ttl <TTL>` | `30` | Batas maksimum TTL / hop (`1` – `64`) |
| `-t <SEC>` | `--timeout <SEC>` | `1.0` | Timeout per paket probe dalam detik (`0.2` – `10.0`) |
| `-T` | `--tcp` | `false` | Gunakan mode TCP probing alih-alih ICMP (otomatis aktif jika target berformat `host:port`) |
| `-P <PORT>` | `--port <PORT>` | `80` *(saat `-T`)* | Nomor port tujuan untuk TCP MTR (mengimplikasikan `--tcp`) |
| — | `--backend <MODE>` | `auto` | *(Unix only)* Pilih backend: `auto`, `raw`, `dgram`, `ping`, atau `tcp` |
| `-h` | `--help` | — | Tampilkan pesan bantuan |
| `-V` | `--version` | — | Tampilkan versi `mtr-rs` |

### Shortcut Keyboard (Mode TUI)

| Tombol | Fungsi |
|---|---|
| `h` / `?` | Buka/tutup panel bantuan & informasi backend aktif |
| `d` | Ganti mode tampilan (**Numeric** → **History** → **Latency Bar**) |
| `r` | Reset seluruh statistik hop |
| `n` | Toggle resolusi Reverse DNS |
| `b` | Toggle tampilkan IP + hostname bersamaan (`--show-ips`) |
| `z` | Toggle lookup nomor ASN (`--aslookup`) |
| `p` / `Space` | Pause / Resume pengiriman probe |
| `o` | Masuk mode kustomisasi urutan & pilihan kolom statistik |
| `j` / `k` atau `↑` / `↓` | Scroll daftar hop ke bawah / atas |
| `q` / `Esc` / `Ctrl+C` | Keluar dari aplikasi |

### Kustomisasi Kolom Statistik (`o`)

Tekan `o` saat di mode TUI, lalu ketik kombinasi huruf kolom yang diinginkan dan tekan `Enter`:

| Kode | Header | Deskripsi |
|---|---|---|
| `L` | `Loss%` | Persentase paket hilang (*packet loss*) |
| `S` | `Snt` | Jumlah paket terkirim |
| `R` | `Rcv` | Jumlah paket diterima |
| `D` | `Drop` | Jumlah paket hilang/timeout |
| `N` | `Last` | RTT terbaru (ms) |
| `A` | `Avg` | Rata-rata RTT (ms) |
| `B` | `Best` | RTT terbaik/terendah (ms) |
| `W` | `Wrst` | RTT terburuk/tertinggi (ms) |
| `V` | `StDev` | Standar deviasi RTT (ms) |
| `J` | `Jttr` | Jitter saat ini (ms) |
| `M` | `Javg` | Rata-rata jitter (ms) |
| `X` | `Jmax` | Jitter maksimum (ms) |

*Default kolom aktif:* `LSNABWV` (`Loss%`, `Snt`, `Last`, `Avg`, `Best`, `Wrst`, `StDev`).

### Desktop GUI & Installer (Linux & Windows)

- **Linux Installer (`mtr-rs-setup-linux-x86_64`)**:
  ```bash
  # Jalankan GUI Installer Wizard
  ./mtr-rs-setup-linux-x86_64

  # Instalasi / uninstall otomatis tanpa GUI (silent)
  ./mtr-rs-setup-linux-x86_64 --silent
  mtr-rs-uninstall --uninstall --silent
  ```
  Installer akan memasang `mtr-rs` & `mtr-rs-gui` ke `~/.local/share/mtr-rs`, membuat symlink di `~/.local/bin`, memasang ikon SVG, serta mendaftarkan launcher di Application Menu & Desktop tanpa memerlukan `sudo`.
- **Menjalankan Linux Desktop GUI langsung**:
  ```bash
  ./mtr-rs-gui-linux-x86_64
  # Atau langsung dengan target awal:
  ./mtr-rs-gui-linux-x86_64 1.1.1.1
  ```
- **Windows Installer (`mtr-rs-setup.exe`)**:
  ```powershell
  # Jalankan GUI Installer Wizard
  .\mtr-rs-setup.exe

  # Instalasi / uninstall otomatis tanpa GUI (silent)
  .\mtr-rs-setup.exe --silent
  & "$env:LOCALAPPDATA\Programs\mtr-rs\uninstall.exe" --uninstall --silent
  ```
  Installer akan memasang `mtr-rs.exe` & `mtr-rs-gui.exe` ke `%LOCALAPPDATA%\Programs\mtr-rs`, menambahkan ke User `PATH`, membuat shortcut Start Menu & Desktop, serta mendaftarkan Uninstaller di Windows Settings tanpa memerlukan Administrator.
- **Menjalankan Windows Desktop GUI langsung**: Buka `mtr-rs-gui.exe` (atau lewat CLI dengan argumen target awal: `mtr-rs-gui.exe 1.1.1.1`).

### Raspberry Pi & Linux ARM (`arm64` / `armv7` / `armv6`)

Binary Linux ARM dibangun secara **static (`musl`)** sehingga langsung berjalan di Raspberry Pi OS, Debian, Ubuntu, Alpine, maupun OpenWrt tanpa bergantung pada versi `glibc`.

1. **Cek arsitektur OS pada perangkat target**:
   ```bash
   uname -m && getconf LONG_BIT
   ```
   Pilih binary yang sesuai:
   - `aarch64` / `64` (Raspberry Pi 3/4/5 OS 64-bit, SBC/server ARM64) → `mtr-rs-linux-arm64`
   - `armv7l` / `32` (Raspberry Pi 2/3/4/Zero 2 W OS 32-bit) → `mtr-rs-linux-armv7`
   - `armv6l` / `32` (Raspberry Pi 1 / Zero / Zero W OS 32-bit) → `mtr-rs-linux-armv6`

2. **Deploy & jalankan via SSH**:
   ```bash
   # Contoh untuk ARM64 (ganti dengan mtr-rs-linux-armv7 atau mtr-rs-linux-armv6 jika 32-bit)
   scp mtr-rs-linux-arm64 root@<IP_TARGET>:/usr/local/bin/mtr-rs
   ssh root@<IP_TARGET> "chmod +x /usr/local/bin/mtr-rs"

   # Mode TUI interaktif (gunakan -t untuk alokasi TTY)
   ssh -t root@<IP_TARGET> "mtr-rs 1.1.1.1"

   # Mode report non-interaktif (5 siklus)
   ssh root@<IP_TARGET> "mtr-rs -r -c 5 1.1.1.1"
   ```

### Android APK

1. Pasang `mtr-rs-release.apk` secara langsung di perangkat Android (atau melalui ADB):
   ```bash
   adb install -r mtr-rs-release.apk
   ```
2. Buka aplikasi **MTR Traceroute**, masukkan hostname/IP target (atau pilih dari riwayat target), atur toggle `DNS`, `IP (-b)`, `ASN (-z)`, serta mode `Auto / IPv4 / IPv6`, lalu tekan **Start**.

---

## Cara Build dari Source

### Prasyarat Umum
- **Rust Toolchain** (`rustup` + `cargo`, edisi 2021)
- *(Opsional Cross-compile Windows dari Linux)*: `mingw-w64` dan target `x86_64-pc-windows-gnu`
- *(Opsional Android APK)*: JDK 17, Android SDK (API 34), Android NDK, dan `cargo-ndk`

### 1. Linux & Android (Termux)

Untuk membangun **paket lengkap Desktop Linux** (`mtr-rs-linux-x86_64`, `mtr-rs-gui-linux-x86_64`, dan `mtr-rs-setup-linux-x86_64`):
```bash
cd mtr-rs
./build-linux.sh
```

Atau jika hanya ingin membangun & memasang CLI/TUI di Linux / Termux:
```bash
cd mtr-rs
./install.sh
```
Script `install.sh` akan mengompilasi binary release (`target/release/mtr-rs`) dan memasangnya ke `~/.local/bin/mtr-rs` (di Linux) atau `$PREFIX/bin/mtr-rs` (di Termux).

### 2. Windows (Native via PowerShell)

Script `build-windows.ps1` mendukung toolchain MSVC maupun GNU (MSYS2 UCRT64/MinGW64) dan otomatis membangun ketiga binary (`mtr-rs.exe`, `mtr-rs-gui.exe`, dan `mtr-rs-setup.exe`):

```powershell
cd mtr-rs
.\build-windows.ps1
```

Atau jika hanya ingin membangun & memasang CLI/TUI secara lokal di Windows (setara dengan `install.sh` di Linux):
```powershell
cd mtr-rs
.\install.ps1
```
Script `install.ps1` akan mengompilasi `mtr-rs.exe`, memasangnya ke `%LOCALAPPDATA%\Programs\mtr-rs\mtr-rs.exe`, dan menambahkannya ke User `PATH`.

### 3. Cross-Compile Linux ARM32 (Raspberry Pi) & ARM64

Binary static musl (`mtr-rs-linux-arm64`, `mtr-rs-linux-armv7`, `mtr-rs-linux-armv6`) dapat di-build langsung dari Linux x86_64 menggunakan `rust-lld` bawaan Rust tanpa perlu cross-GCC eksternal:
```bash
rustup target add aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf arm-unknown-linux-musleabihf
cd mtr-rs
./build-arm-linux.sh
```

### 4. Cross-Compile Windows dari Linux

Pastikan target `x86_64-pc-windows-gnu` dan linker `mingw-w64` sudah terpasang:
```bash
rustup target add x86_64-pc-windows-gnu
cd mtr-rs
./build-windows-from-linux.sh
```

### 5. Android APK

**Langkah 1 — Build Native Library Rust (`libmtr_core.so`):**
```bash
rustup target add aarch64-linux-android armv7-linux-androideabi
cargo install cargo-ndk
cd mtr-android
./build-rust-ndk.sh
```
*(Alternatif build cepat tanpa NDK via Termux tersedia di [mtr-android/README.md](mtr-android/README.md)).*

**Langkah 2 — Build Signed Release APK:**
```bash
cd mtr-android
./build-release.sh
```
Output signed APK akan tersimpan di `mtr-rs-release.apk`. Untuk build debug:
```bash
cd mtr-android
./gradlew assembleDebug
```

---

## Arsitektur Singkat

1. **Probe Loop (`probe.rs`, `probe_unix.rs`, `probe_windows.rs`)**:
   - Mengirimkan paket ICMP Echo dengan TTL bertahap (`1..=max_ttl`) secara konkuren per siklus.
   - Mendeteksi *ICMP Time Exceeded* (hop perantara) maupun *ICMP Echo Reply* (host tujuan) secara akurat pada IPv4 dan IPv6.
2. **State & Statistik (`stats.rs`)**:
   - Menyimpan histori hingga 120 sampel per hop, menghitung metrik RTT/loss/jitter secara *real-time*, dan menjalankan thread background untuk resolusi Reverse DNS tanpa memblokir UI.
3. **ASN Cache (`asn.rs`)**:
   - Mengelompokkan alamat IP hop dan melakukan query batch ke server WHOIS Team Cymru (`whois.cymru.com:43`) dengan caching lokal.
4. **JNI Bridge (`mtr-android/rust-core/` & `MtrBridge.kt`)**:
   - Mengekspos engine probing Rust yang sama ke aplikasi Android Kotlin/Jetpack Compose melalui pustaka dinamis `libmtr_core.so`.

---

## Troubleshooting & Catatan Teknis

- **Muncul `cannot execute binary file: Exec format error` di Raspberry Pi / Linux ARM?**
  Arsitektur OS tidak cocok dengan binary yang disalin (misalnya OS 32-bit `armv6l`/`armv7l` menjalankan binary `arm64`). Cek dengan `uname -m && getconf LONG_BIT` lalu pilih `mtr-rs-linux-armv6`, `mtr-rs-linux-armv7`, atau `mtr-rs-linux-arm64` yang sesuai.
- **Linux tanpa root menggunakan `ping` alih-alih `dgram-icmp`?**
  Pastikan kernel mengizinkan unprivileged ICMP sockets untuk grup user Anda:
  ```bash
  sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
  ```
- **Ingin menggunakan `raw-icmp` di Linux tanpa menjalankan sebagai `root`?**
  Berikan capability `cap_net_raw` ke binary:
  ```bash
  sudo setcap cap_net_raw+ep ~/.local/bin/mtr-rs
  ```
- **Hop menampilkan `???` atau `100% Loss` di tengah rute?**
  Hal ini normal jika router perantara membatasi atau memblokir balasan ICMP *Time Exceeded* (rate-limiting/firewall), selama hop tujuan akhir tetap merespons dengan normal.
- **Dokumentasi Sub-Proyek**:
  - Detail CLI/TUI: [mtr-rs/README.md](mtr-rs/README.md)
  - Detail Android APK: [mtr-android/README.md](mtr-android/README.md)
