#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TARGET="x86_64-pc-windows-gnu"
cd "$SCRIPT_DIR"

echo "==> Cross-compiling mtr-rs (CLI/TUI + Desktop GUI + Windows Installer) for Windows ($TARGET)..."

cargo build --release --target "$TARGET" --bin mtr-rs
cargo build --release --target "$TARGET" --features gui --bin mtr-rs-gui

OUT_CLI="$SCRIPT_DIR/target/$TARGET/release/mtr-rs.exe"
OUT_GUI="$SCRIPT_DIR/target/$TARGET/release/mtr-rs-gui.exe"

mkdir -p "$SCRIPT_DIR/target/release"
echo "==> Packaging payloads for mtr-rs-setup.exe..."
gzip -9 -c "$OUT_CLI" > "$SCRIPT_DIR/target/release/mtr-rs.exe.gz"
gzip -9 -c "$OUT_GUI" > "$SCRIPT_DIR/target/release/mtr-rs-gui.exe.gz"

cargo build --release --target "$TARGET" --features installer --bin mtr-rs-setup
OUT_SETUP="$SCRIPT_DIR/target/$TARGET/release/mtr-rs-setup.exe"

cp -f "$OUT_CLI" "$ROOT_DIR/mtr-rs.exe"
cp -f "$OUT_CLI" "$ROOT_DIR/mtr-rs-windows-x86_64.exe"
cp -f "$OUT_GUI" "$ROOT_DIR/mtr-rs-gui.exe"
cp -f "$OUT_SETUP" "$ROOT_DIR/mtr-rs-setup.exe"

echo "==> Done! Windows binaries:"
ls -lh "$ROOT_DIR/mtr-rs.exe" "$ROOT_DIR/mtr-rs-windows-x86_64.exe" "$ROOT_DIR/mtr-rs-gui.exe" "$ROOT_DIR/mtr-rs-setup.exe"
