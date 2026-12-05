# mtr-rs

Aplikasi **MTR (My Traceroute)** lintas platform (**Windows**, **Linux**, dan **Android/Termux**) yang ditulis dengan **Rust**, dengan tampilan TUI klasik, dukungan **IPv4 & IPv6**, **Reverse DNS**, dan **ASN Lookup (`-z`)**.

## Dukungan Platform & Backend

| Platform | Backend Utama | Hak Akses |
|---|---|---|
| **Linux** | `raw-icmp` -> `dgram-icmp` (`IP_RECVERR`) -> `ping` | Tanpa root (`dgram-icmp` / `ping`), atau root (`raw-icmp`) |
| **Android (Termux)** | `raw-icmp` -> `dgram-icmp` -> `ping` | Tanpa root atau root |
| **Windows** | `windows-icmp` (`iphlpapi.dll` `IcmpSendEcho` / `Icmp6SendEcho2`) -> `ping.exe` | **Tanpa Administrator** |

## Cara Build

### Linux
```bash
cd /mnt/data/rust/mtr-rs
./install.sh
# Binary: target/release/mtr-rs (juga terinstall ke ~/.local/bin/mtr-rs)
```

### Windows (PowerShell / Command Prompt)
Pastikan Rust (`rustup`) sudah terpasang di Windows:
```powershell
cd mtr-rs
.\build-windows.ps1
# Binary: target\release\mtr-rs.exe
```

### Android (Termux)
```bash
pkg install rust
cd ~/mtr-rs
./install.sh
# Binary: target/release/mtr-rs (juga terinstall ke $PREFIX/bin/mtr-rs)
```

## Contoh Penggunaan

```bash
# Mode TUI interaktif
mtr-rs fb.com

# TUI dengan ASN Lookup (-z) dan IP + Hostname (-b)
mtr-rs -z -b fb.com

# Paksa IPv4 atau IPv6
mtr-rs -4 1.1.1.1
mtr-rs -6 fb.com

# Report mode non-interaktif (5 siklus)
mtr-rs -r -w -z -b -c 5 fb.com

# TCP port accessibility test (default port 80; tcp6 untuk paksa IPv6)
mtr-rs tcp 103.250.11.168:22020
mtr-rs tcp [2607:f8b0::2]:80
mtr-rs tcp example.com:443
mtr-rs tcp6 google.com:443

# TCP MTR / TCP traceroute (tanpa root)
mtr-rs 103.250.11.168:22020
mtr-rs -T -P 22020 103.250.11.168
```

## Shortcut Keyboard (Mode TUI)

| Tombol | Fungsi |
|---|---|
| `h` / `?` | Bantuan & info backend aktif |
| `d` | Ganti mode tampilan (Numeric / History / Latency Bar) |
| `r` | Reset statistik |
| `n` | Toggle resolusi DNS |
| `b` | Toggle tampilkan IP + hostname bersamaan (`--show-ips`) |
| `z` | Toggle lookup nomor ASN (`--aslookup`) |
| `p` / `Space` | Pause / Resume probing |
| `o` | Ubah urutan & kolom statistik |
| `j` / `k` atau `↑` / `↓` | Scroll daftar hop |
| `q` / `Esc` | Keluar |
