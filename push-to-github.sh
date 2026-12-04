#!/usr/bin/env bash
set -euo pipefail

cd /mnt/data/rust

if [ ! -d .git ]; then
    git init -b main
fi

if git remote get-url origin >/dev/null 2>&1; then
    git remote set-url origin https://github.com/jorembet/mtr-rs.git
else
    git remote add origin https://github.com/jorembet/mtr-rs.git
fi

git add -A
git status --short

if ! git diff --cached --quiet; then
    git commit -m "Initial commit: mtr-rs (Linux, Windows, Android Termux & APK)"
fi

git push -u origin main
