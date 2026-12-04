# MTR Traceroute Android APK (Rust Core + Jetpack Compose)

Aplikasi Android native (**APK**) untuk MTR Traceroute dengan engine inti **Rust (`libmtr_core.so` via JNI)** dan antarmuka **Jetpack Compose (Material 3)**.

## Fitur
- Probing IPv4 & IPv6 real-time tanpa root (`dgram-icmp` + `IP_RECVERR` / `ping` fallback)
- Reverse DNS asinkron (`DNS`), tampilkan IP + hostname (`IP (-b)`), dan ASN Lookup (`ASN (-z)` via Team Cymru Bulk WHOIS)
- Statistik lengkap (`Loss%`, `Snt`, `Last`, `Avg`, `Best`, `Wrst`, `StDev`) + latency bar visual
- Kontrol `Start / Stop`, `Pause / Resume`, `Reset`, dan mode `Auto / IPv4 / IPv6`

## Cara Build APK

### Langkah 1: Build Native Library Rust (`libmtr_core.so`)

**Cara A — Lewat Termux (paling cepat, tanpa install Android NDK di laptop):**
1. Di Termux (source `~/mtr-core` sudah disalin otomatis):
   ```bash
   cd ~/mtr-core
   cargo build --release
   ```
2. Di laptop, salin hasil `.so` ke folder `jniLibs`:
   ```bash
   mkdir -p /mnt/data/rust/mtr-android/app/src/main/jniLibs/arm64-v8a
   cp /run/user/1000/gvfs/sftp:host=192.168.1.26,port=8022,user=root/data/data/com.termux/files/home/mtr-core/target/release/libmtr_core.so \
      /mnt/data/rust/mtr-android/app/src/main/jniLibs/arm64-v8a/
   ```

**Cara B — Langsung di Laptop (membutuhkan `rustup` + Android NDK + `cargo-ndk`):**
```bash
rustup target add aarch64-linux-android armv7-linux-androideabi
cargo install cargo-ndk
./build-rust-ndk.sh
```

### Langkah 2: Build & Install APK
```bash
cd /mnt/data/rust/mtr-android
./gradlew assembleDebug
```

APK hasil build berada di:
`app/build/outputs/apk/debug/app-debug.apk`

Untuk langsung install ke HP via ADB:
```bash
adb install -r app/build/outputs/apk/debug/app-debug.apk
```
