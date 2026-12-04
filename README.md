# mtr-rs

**My Traceroute (MTR)** lintas platform yang ditulis dengan **Rust** — tersedia untuk **Linux**, **Windows**, **Android (Termux)**, dan **Android APK (Rust JNI + Jetpack Compose)**.

## Fitur Utama
- **Probing Multi-Backend IPv4 & IPv6**:
  - **Linux / Android**: `raw-icmp` -> `dgram-icmp` (`IP_RECVERR`, tanpa root) -> `ping` fallback.
  - **Windows**: Native `iphlpapi.dll` (`IcmpSendEcho` / `Icmp6SendEcho2`, tanpa Administrator) -> `ping.exe` fallback.
- **Statistik Akurat**: `Loss%`, `Snt`, `Rcv`, `Drop`, `Last`, `Avg`, `Best`, `Wrst`, `StDev` (algoritma Welford), dan jitter.
- **Reverse DNS & ASN Lookup (`-z`)**: Resolusi hostname asinkron, tampilkan IP + hostname (`-b`), dan lookup nomor AS via Team Cymru Bulk WHOIS TCP.
- **TUI Klasik (`mtr-rs/`)**: 3 mode tampilan (`Numeric`, `History`, `Latency Bar`), kustomisasi kolom (`o`), pause (`p`), reset (`r`), dan mode report (`-r` / `-w`).
- **Android APK (`mtr-android/`)**: Engine Rust (`libmtr_core.so` via JNI) + UI Jetpack Compose bergaya terminal klasik MTR dengan penyimpanan riwayat host/IP.

## Struktur Repositori
```
.
├── mtr-rs/                    # Aplikasi CLI & TUI (Linux, Windows, Android/Termux)
├── mtr-android/               # Proyek Android APK (Rust JNI Core + Jetpack Compose)
├── mtr-rs-linux-x86_64        # Binary release Linux x86_64
├── mtr-rs-windows-x86_64.exe  # Binary release Windows x86_64 (jika tersedia)
├── mtr-rs-android-arm64       # Binary release Android ARM64 (Termux)
└── mtr-rs-release.apk         # Signed Release APK Android (jika tersedia)
```

## Cara Penggunaan Cepat

### CLI / TUI (Linux / Windows / Termux)
```bash
# Mode TUI interaktif
./mtr-rs-linux-x86_64 fb.com

# Dengan ASN Lookup (-z) dan IP + Hostname (-b)
./mtr-rs-linux-x86_64 -z -b fb.com

# Report mode (5 siklus)
./mtr-rs-linux-x86_64 -r -w -z -b -c 5 1.1.1.1
```

### Build dari Source
- **Linux / Termux**: `cd mtr-rs && ./install.sh`
- **Windows (dari Linux via mingw-w64)**: `cd mtr-rs && ./build-windows-from-linux.sh`
- **Windows (native PowerShell)**: `cd mtr-rs && .\build-windows.ps1`
- **Android APK**: `cd mtr-android && ./build-release.sh`
