#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "==> Building mtr-rs (release)..."
cargo build --release

if [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/bin" ]; then
    INSTALL_DIR="$PREFIX/bin"
else
    INSTALL_DIR="$HOME/.local/bin"
    mkdir -p "$INSTALL_DIR"
fi

echo "==> Installing mtr-rs to $INSTALL_DIR/mtr-rs..."
install -m 755 target/release/mtr-rs "$INSTALL_DIR/mtr-rs"

echo "==> Done! Jalankan dari mana saja dengan: mtr-rs fb.com"
