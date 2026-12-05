$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Compress-GzipFile([string]$SourcePath, [string]$DestPath) {
    $inStream = [System.IO.File]::OpenRead($SourcePath)
    try {
        $outStream = [System.IO.File]::Create($DestPath)
        try {
            $gzip = New-Object System.IO.Compression.GZipStream($outStream, [System.IO.Compression.CompressionLevel]::Optimal)
            try {
                $inStream.CopyTo($gzip)
            } finally {
                $gzip.Dispose()
            }
        } finally {
            $outStream.Dispose()
        }
    } finally {
        $inStream.Dispose()
    }
}

Write-Host "==> Building mtr-rs (CLI/TUI + GUI + Windows Installer)..." -ForegroundColor Cyan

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

& cargo @cargoArgsPrefix build --release --features gui --bin mtr-rs-gui
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$outCli = Join-Path $PSScriptRoot "target\release\mtr-rs.exe"
$outGui = Join-Path $PSScriptRoot "target\release\mtr-rs-gui.exe"

Write-Host "==> Packaging payloads for mtr-rs-setup.exe..." -ForegroundColor Cyan
Compress-GzipFile $outCli "$outCli.gz"
Compress-GzipFile $outGui "$outGui.gz"

& cargo @cargoArgsPrefix build --release --features installer --bin mtr-rs-setup
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$rootDir = Split-Path $PSScriptRoot -Parent
$outSetup = Join-Path $PSScriptRoot "target\release\mtr-rs-setup.exe"
$rootCli = Join-Path $rootDir "mtr-rs.exe"
$rootCliArch = Join-Path $rootDir "mtr-rs-windows-x86_64.exe"
$rootGui = Join-Path $rootDir "mtr-rs-gui.exe"
$rootSetup = Join-Path $rootDir "mtr-rs-setup.exe"

Copy-Item -Force $outCli $rootCli
Copy-Item -Force $outCli $rootCliArch
Copy-Item -Force $outGui $rootGui
Copy-Item -Force $outSetup $rootSetup

Write-Host "==> Done! Binary tersedia di:" -ForegroundColor Green
Write-Host "    - $rootCli (CLI/TUI)"
Write-Host "    - $rootCliArch (CLI/TUI x86_64)"
Write-Host "    - $rootGui (Desktop GUI)"
Write-Host "    - $rootSetup (Windows Installer Wizard)"
