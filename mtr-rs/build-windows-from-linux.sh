#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "==> Cross-compiling mtr-rs.exe for Windows (x86_64-pc-windows-gnu)..."
cargo build --release --target x86_64-pc-windows-gnu

OUT="/mnt/data/rust/mtr-rs-windows-x86_64.exe"
cp target/x86_64-pc-windows-gnu/release/mtr-rs.exe "$OUT"

echo "==> Done! Windows binary:"
ls -lh "$OUT"
