#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

KEYSTORE="app/mtr-release.jks"
PASS="${MTR_KEYSTORE_PASS:-mtrrs123456}"
ALIAS="${MTR_KEY_ALIAS:-mtrrs}"

if [ ! -f "$KEYSTORE" ]; then
    echo "==> Generating release keystore ($KEYSTORE)..."
    keytool -genkeypair -v \
        -keystore "$KEYSTORE" \
        -alias "$ALIAS" \
        -keyalg RSA \
        -keysize 2048 \
        -validity 10000 \
        -storepass "$PASS" \
        -keypass "$PASS" \
        -dname "CN=MTR Traceroute, OU=App, O=MtrRs, L=ID, ST=ID, C=ID"
fi

echo "==> Building signed release APK..."
./gradlew assembleRelease

APK_SRC="app/build/outputs/apk/release/app-release.apk"
APK_OUT="/mnt/data/rust/mtr-rs-release.apk"
cp "$APK_SRC" "$APK_OUT"

echo "==> Done! Signed Release APK:"
ls -lh "$APK_OUT"
