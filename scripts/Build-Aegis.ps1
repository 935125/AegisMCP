# Build-Aegis.ps1 — Build the AegisMCP Go backend and frontend
param(
    [string]$GoPath = "D:\GoToolchain\go\bin\go.exe",
    [string]$OutputDir = "D:\AegisMCP\bin",
    [switch]$SkipFrontend
)

$ErrorActionPreference = "Stop"
Set-Location D:\AegisMCP

# ── 1. Locate Go ────────────────────────────────────────────────────────────
if (-not (Test-Path $GoPath)) {
    # Try PATH
    $goInPath = (Get-Command go -ErrorAction SilentlyContinue)?.Source
    if ($goInPath) {
        $GoPath = $goInPath
    } else {
        Write-Error "Go compiler not found at '$GoPath' and not in PATH. Run: winget install GoLang.Go"
        exit 1
    }
}
Write-Host "[Build] Using Go: $GoPath"
& $GoPath version

# ── 2. Ensure dependencies are downloaded ──────────────────────────────────
Write-Host "[Build] Downloading dependencies..."
& $GoPath mod tidy
& $GoPath mod download

# ── 3. Build backend ────────────────────────────────────────────────────────
New-Item -ItemType Directory -Force $OutputDir | Out-Null
Write-Host "[Build] Building cmd/aegis..."
$env:GOOS = "windows"
$env:GOARCH = "amd64"
$env:CGO_ENABLED = "0"
& $GoPath build -ldflags "-s -w" -o "$OutputDir\aegis.exe" .\cmd\aegis\
if ($LASTEXITCODE -ne 0) { Write-Error "Go build failed"; exit 1 }
Write-Host "[Build] aegis.exe built: $OutputDir\aegis.exe"

# ── 4. Build frontend ───────────────────────────────────────────────────────
if (-not $SkipFrontend) {
    if (Test-Path "web\package.json") {
        Write-Host "[Build] Installing frontend dependencies..."
        Set-Location web
        npm install --prefer-offline
        Write-Host "[Build] Running frontend type check..."
        npm run typecheck
        Write-Host "[Build] Building frontend..."
        npm run build
        Set-Location ..
        Write-Host "[Build] Frontend built: web\dist\"
    } else {
        Write-Host "[Build] Frontend not yet scaffolded, skipping."
    }
}

Write-Host ""
Write-Host "Build complete."
Write-Host "  Backend : $OutputDir\aegis.exe"
if (-not $SkipFrontend -and (Test-Path "web\dist")) {
    Write-Host "  Frontend: web\dist\"
}
