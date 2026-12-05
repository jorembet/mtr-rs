$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "==> Building mtr-rs (release)..." -ForegroundColor Cyan

$hasMsvc = $null -ne (Get-Command link.exe -ErrorAction SilentlyContinue)
$cargoArgsPrefix = @()
if (-not $hasMsvc) {
    if (Test-Path "C:\msys64\ucrt64\bin\gcc.exe") {
        $env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH
        $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_AR = "C:\msys64\ucrt64\bin\ar.exe"
    } elseif (Test-Path "C:\msys64\mingw64\bin\gcc.exe") {
        $env:PATH = "C:\msys64\mingw64\bin;" + $env:PATH
        $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_AR = "C:\msys64\mingw64\bin\ar.exe"
    }
    $cargoArgsPrefix = @("+stable-x86_64-pc-windows-gnu")
}

& cargo @cargoArgsPrefix build --release --bin mtr-rs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$installDir = if ($env:LOCALAPPDATA) {
    Join-Path $env:LOCALAPPDATA "Programs\mtr-rs"
} else {
    Join-Path $env:USERPROFILE "AppData\Local\Programs\mtr-rs"
}

New-Item -ItemType Directory -Force -Path $installDir | Out-Null

$srcCli = Join-Path $PSScriptRoot "target\release\mtr-rs.exe"
$destCli = Join-Path $installDir "mtr-rs.exe"

Write-Host "==> Installing mtr-rs.exe to $destCli..." -ForegroundColor Cyan
Copy-Item -Force $srcCli $destCli

$curPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($null -eq $curPath) { $curPath = "" }
$parts = $curPath -split ";" | Where-Object { $_.Trim() -ne "" }
$exists = $parts | Where-Object { $_.TrimEnd("\") -ieq $installDir.TrimEnd("\") }
if (-not $exists) {
    Write-Host "==> Adding $installDir to User PATH..." -ForegroundColor Cyan
    $newPath = ($parts + $installDir) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
}

Write-Host "==> Done! Buka terminal baru lalu jalankan dari mana saja dengan: mtr-rs fb.com" -ForegroundColor Green
