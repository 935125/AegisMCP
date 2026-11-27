# Test-Aegis.ps1 — Run all Go tests for AegisMCP
param(
    [string]$GoPath = "D:\GoToolchain\go\bin\go.exe",
    [switch]$Race,
    [switch]$Verbose
)

$ErrorActionPreference = "Stop"
Set-Location D:\AegisMCP

if (-not (Test-Path $GoPath)) {
    $goInPath = (Get-Command go -ErrorAction SilentlyContinue)?.Source
    if ($goInPath) { $GoPath = $goInPath }
    else { Write-Error "Go compiler not found. Run Build-Aegis.ps1 first."; exit 1 }
}

$env:CGO_ENABLED = "0"

$testArgs = @("test")
if ($Verbose) { $testArgs += "-v" }
if ($Race) {
    Write-Host "[Test] Running with race detector..."
    $testArgs += "-race"
}
$testArgs += "-timeout", "120s"
$testArgs += "./..."

Write-Host "[Test] Running: go $($testArgs -join ' ')"
& $GoPath @testArgs

if ($LASTEXITCODE -ne 0) {
    Write-Error "Tests FAILED (exit code $LASTEXITCODE)"
    exit 1
}

Write-Host ""
Write-Host "[Test] All tests PASSED."

# ── Vet ─────────────────────────────────────────────────────────────────────
Write-Host "[Test] Running go vet..."
& $GoPath vet ./...
if ($LASTEXITCODE -ne 0) { Write-Error "go vet found issues"; exit 1 }
Write-Host "[Test] go vet: clean."
