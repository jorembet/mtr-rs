#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$SCRIPT_DIR"

TARGETS=(
  "aarch64-unknown-linux-musl:mtr-rs-linux-arm64"
  "armv7-unknown-linux-musleabihf:mtr-rs-linux-armv7"
  "arm-unknown-linux-musleabihf:mtr-rs-linux-armv6"
)

for entry in "${TARGETS[@]}"; do
  TARGET="${entry%%:*}"
  OUT_NAME="${entry##*:}"

  echo "==> Building mtr-rs (CLI/TUI static musl) for ${TARGET}..."
  cargo build --release --target "$TARGET" --bin mtr-rs

  SRC_BIN="$SCRIPT_DIR/target/$TARGET/release/mtr-rs"
  DST_BIN="$ROOT_DIR/$OUT_NAME"
  cp -f "$SRC_BIN" "$DST_BIN"
  chmod +x "$DST_BIN"
done

echo "==> Done! Linux ARM binaries:"
ls -lh "$ROOT_DIR/mtr-rs-linux-arm64" "$ROOT_DIR/mtr-rs-linux-armv7" "$ROOT_DIR/mtr-rs-linux-armv6"
