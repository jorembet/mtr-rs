$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "==> Building mtr-rs for Windows (release)..." -ForegroundColor Cyan
cargo build --release

$out = Join-Path $PSScriptRoot "target\release\mtr-rs.exe"
Write-Host "==> Done! Binary tersedia di: $out" -ForegroundColor Green
Write-Host "    Contoh: .\target\release\mtr-rs.exe -z -b fb.com"
