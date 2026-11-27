# Runs the real local daemon/bridge demonstration in an isolated test directory.
# No production token is read, printed or supplied to the MCP client.
param([string]$GoPath = '')
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $GoPath) {
    $command=Get-Command go -ErrorAction SilentlyContinue
    if ($command) { $GoPath=$command.Source }
    elseif (Test-Path -LiteralPath 'D:\GoToolchain\go\bin\go.exe') { $GoPath='D:\GoToolchain\go\bin\go.exe' }
    else { throw 'Go unavailable; deterministic demonstration BLOCKED.' }
}
Push-Location $repoRoot
try {
    $listed = @(& $GoPath test -list '^TestDaemonEndToEnd$' ./cmd/aegis)
    if ($LASTEXITCODE -ne 0 -or -not ($listed -contains 'TestDaemonEndToEnd')) { throw 'End-to-end demonstration test unavailable; no demonstration pass claimed.' }
    & $GoPath test -count=1 -v -timeout 180s -run '^TestDaemonEndToEnd$' ./cmd/aegis
    if ($LASTEXITCODE -ne 0) { throw 'Synthetic end-to-end demonstration failed.' }
    Write-Host '[Demo] Executed local daemon/client integration assertions with synthetic fixtures. See test output for actual scope.'
} finally { Pop-Location }
