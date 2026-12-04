#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/rust-core"

echo "==> Building libmtr_core.so for Android (arm64-v8a & armeabi-v7a) via cargo-ndk..."
cargo ndk -t arm64-v8a -t armeabi-v7a -o ../app/src/main/jniLibs build --release
echo "==> Done! Native libraries placed in app/src/main/jniLibs/"
