param([string]$DataDir = '')
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $DataDir) { $DataDir = Join-Path $repoRoot '.aegismcp' }
$DataDir = [IO.Path]::GetFullPath($DataDir)
$statePath = Join-Path $DataDir 'service.json'
if (-not (Test-Path -LiteralPath $statePath)) { Write-Host '[Stop] No owned service PID state; no processes stopped.'; return }
$state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
$service = Get-Process -Id $state.process_id -ErrorAction SilentlyContinue
if (-not $service) {
    Remove-Item -LiteralPath $statePath
    Write-Host '[Stop] Removed stale PID state; no running process.'
    return
}
$expectedBinary = Join-Path $repoRoot 'bin\aegis.exe'
if ($service.Path -ne $expectedBinary -or $state.binary -ne $expectedBinary -or $service.StartTime.ToUniversalTime().ToString('o') -ne $state.start_time_utc) {
    throw 'PID ownership check failed; refusing to stop another process.'
}
if ($state.management_port -lt 1024 -or $state.management_port -gt 65535) { throw 'Invalid management port in service state.' }
$tokenPath = Join-Path $DataDir 'mgmt.token'
if (-not (Test-Path -LiteralPath $tokenPath)) { throw 'Authenticated shutdown BLOCKED: management token unavailable.' }
$adminToken = [IO.File]::ReadAllText($tokenPath).Trim()
$url = "http://127.0.0.1:$($state.management_port)/api/v1/shutdown"
$null = Invoke-RestMethod -Method Post -Uri $url -Headers @{Authorization="Bearer $adminToken"} -TimeoutSec 5
if (-not $service.WaitForExit(10000)) { throw 'Graceful shutdown timed out; no force kill was performed. Inspect service logs.' }
Remove-Item -LiteralPath $statePath
Write-Host '[Stop] Owned service exited gracefully; audit and provenance stores closed.'
