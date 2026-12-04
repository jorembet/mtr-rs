#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$SCRIPT_DIR"

ARCH="$(uname -m)"

echo "==> Building mtr-rs (CLI/TUI + Desktop GUI + Linux Installer) untuk Linux ($ARCH)..."

cargo build --release --bin mtr-rs
cargo build --release --features gui --bin mtr-rs-gui

OUT_CLI="$SCRIPT_DIR/target/release/mtr-rs"
OUT_GUI="$SCRIPT_DIR/target/release/mtr-rs-gui"

echo "==> Packaging payloads untuk mtr-rs-setup..."
gzip -9 -c "$OUT_CLI" > "${OUT_CLI}.gz"
gzip -9 -c "$OUT_GUI" > "${OUT_GUI}.gz"

cargo build --release --features installer --bin mtr-rs-setup
OUT_SETUP="$SCRIPT_DIR/target/release/mtr-rs-setup"

ROOT_CLI="$ROOT_DIR/mtr-rs-linux-${ARCH}"
ROOT_GUI="$ROOT_DIR/mtr-rs-gui-linux-${ARCH}"
ROOT_SETUP="$ROOT_DIR/mtr-rs-setup-linux-${ARCH}"

cp -f "$OUT_CLI" "$ROOT_CLI"
cp -f "$OUT_GUI" "$ROOT_GUI"
cp -f "$OUT_SETUP" "$ROOT_SETUP"
chmod +x "$ROOT_CLI" "$ROOT_GUI" "$ROOT_SETUP"

echo "==> Done! Binary Linux tersedia di:"
ls -lh "$ROOT_CLI" "$ROOT_GUI" "$ROOT_SETUP"
