# Start-Aegis.ps1 — Start the AegisMCP security runtime
param(
    [string]$GoPath = "D:\GoToolchain\go\bin\go.exe",
    [string]$Mode = "broker",
    [int]$ManagementPort = 8787,
    [switch]$Build
)

$ErrorActionPreference = "Stop"
$AegisDir = "D:\AegisMCP"
$BinPath  = "$AegisDir\bin\aegis.exe"

Write-Host "======================================"
Write-Host "  AegisMCP Security Runtime"
Write-Host "======================================"

# ── 1. Build if requested or binary missing ─────────────────────────────────
if ($Build -or -not (Test-Path $BinPath)) {
    Write-Host "[Start] Building AegisMCP..."
    & "$AegisDir\scripts\Build-Aegis.ps1" -GoPath $GoPath -SkipFrontend
}

# ── 2. Health pre-check ──────────────────────────────────────────────────────
Write-Host "[Start] Binary: $BinPath"
& $BinPath doctor

# ── 3. Report active mode and isolation capabilities ────────────────────────
Write-Host "[Start] Mode: $Mode"
if ($Mode -eq "enforce") {
    $dockerOk = (Get-Command docker -ErrorAction SilentlyContinue) -ne $null
    if (-not $dockerOk) {
        Write-Warning "Enforce mode requested but Docker is not installed."
        Write-Warning "ISOLATION_UNAVAILABLE — refusing Enforce mode activation."
        Write-Warning "Change mode to 'broker' or install Docker Desktop."
        exit 1
    }
}

# ── 4. Launch management daemon ──────────────────────────────────────────────
Write-Host "[Start] Management API: http://127.0.0.1:$ManagementPort"
Write-Host "[Start] NOTE: stdio transport is for MCP clients (Antigravity, Claude Code, Cursor)"
Write-Host "[Start] Configure your MCP client with:"
Write-Host ""
Write-Host "  {`"mcpServers`":{`"aegismcp`":{`"command`":`"$BinPath`",`"args`":[`"serve`",`"--transport`",`"stdio`",`"--mode`",`"$Mode`"]}}}"
Write-Host ""
Write-Host "[Start] AegisMCP is ready. Run MCP client to start gateway."
Write-Host "        Health check: Invoke-WebRequest http://127.0.0.1:$ManagementPort/api/v1/health"
Write-Host "======================================"
