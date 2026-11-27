param(
    [string]$GoPath = '',
    [ValidateSet('','observe','broker','enforce')][string]$Mode = '',
    [ValidateRange(1024,65535)][int]$ManagementPort = 8787,
    [string]$DataDir = '',
    [string]$ConfigPath = '',
    [switch]$Demo,
    [switch]$Build
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$binary = Join-Path $repoRoot 'bin\aegis.exe'
if (-not $DataDir) { $DataDir = Join-Path $repoRoot '.aegismcp' }
$DataDir = [IO.Path]::GetFullPath($DataDir)
if (-not $ConfigPath) { $ConfigPath = Join-Path $DataDir 'config.yaml' }
$ConfigPath = [IO.Path]::GetFullPath($ConfigPath)
if ($Build -or -not (Test-Path -LiteralPath $binary)) { & (Join-Path $PSScriptRoot 'Build-Aegis.ps1') -GoPath $GoPath }
if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw 'Aegis executable unavailable.' }
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
if (-not (Test-Path -LiteralPath $ConfigPath)) {
    $initialMode = 'broker'
    if ($Mode) { $initialMode = $Mode }
    $quotedData = $DataDir.Replace("'","''")
    $quotedPolicy = (Join-Path $DataDir 'policy.yaml').Replace("'","''")
    $quotedDB = (Join-Path $DataDir 'aegis.db').Replace("'","''")
    $demoValue = if ($Demo) { 'true' } else { 'false' }
    @"
version: 1
mode: $initialMode
management_addr: 127.0.0.1
management_port: $ManagementPort
data_dir: '$quotedData'
policy_file: '$quotedPolicy'
database_path: '$quotedDB'
max_payload_bytes: 1048576
demo:
  enabled: $demoValue
  label: '[SYNTHETIC LOCAL FIXTURES]'
"@ | Set-Content -LiteralPath $ConfigPath -Encoding UTF8
    Write-Host '[Start] Created local configuration; production configuration starts with default-deny policy.'
} elseif ($Demo) { throw 'Existing configuration preserved. Enable demo explicitly in that file or choose a new DataDir.' }

$statePath = Join-Path $DataDir 'service.json'
$tokenPath = Join-Path $DataDir 'mgmt-read.token'
$baseURL = "http://127.0.0.1:$ManagementPort"
function Read-ServiceStatus {
    if (-not (Test-Path -LiteralPath $tokenPath)) { return $null }
    $readToken = [IO.File]::ReadAllText($tokenPath).Trim()
    try { return Invoke-RestMethod -Uri "$baseURL/api/v1/status" -Headers @{Authorization="Bearer $readToken"} -TimeoutSec 2 -ErrorAction Stop }
    catch { return $null }
}
if (Test-Path -LiteralPath $statePath) {
    $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    $existing = Get-Process -Id $state.process_id -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.Path -ne $binary -or $existing.StartTime.ToUniversalTime().ToString('o') -ne $state.start_time_utc) { throw 'PID state does not identify the original executable instance; inspect service.json before continuing.' }
        $status = Read-ServiceStatus
        if (-not $status) { throw 'Owned service is running but authenticated health is unavailable.' }
        if ($Mode -and $status.mode -ne $Mode) { throw 'Existing service mode differs from requested mode.' }
        Write-Host "[Start] Existing service healthy: mode=$($status.mode) synthetic_demo=$($status.synthetic_demo) URL=$baseURL"
        return
    }
    Remove-Item -LiteralPath $statePath
    Write-Host '[Start] Removed stale PID state; persistent security state retained.'
}
$probe = New-Object System.Net.Sockets.TcpClient
try {
    $connect = $probe.ConnectAsync('127.0.0.1',$ManagementPort)
    try { [void]$connect.Wait(300) } catch { }
    if ($probe.Connected) { throw "Port $ManagementPort is already occupied; refusing a conflicting service." }
} finally { $probe.Dispose() }
$arguments = 'daemon --config "' + $ConfigPath + '"'
if ($Mode) { $arguments += ' --mode ' + $Mode }
$stdoutPath = Join-Path $DataDir 'service.stdout.log'
$stderrPath = Join-Path $DataDir 'service.stderr.log'
$service = Start-Process -FilePath $binary -ArgumentList $arguments -WorkingDirectory $repoRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
[ordered]@{process_id=$service.Id;start_time_utc=$service.StartTime.ToUniversalTime().ToString('o');binary=$binary;data_dir=$DataDir;config=$ConfigPath;management_port=$ManagementPort} | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
$deadline = [DateTime]::UtcNow.AddSeconds(15)
do {
    $service.Refresh()
    if ($service.HasExited) {
        Remove-Item -LiteralPath $statePath -ErrorAction SilentlyContinue
        throw "Daemon exited with code $($service.ExitCode). Inspect $stderrPath; enforce mode refuses unavailable isolation."
    }
    $status = Read-ServiceStatus
    if ($status) {
        if ($Mode -and $status.mode -ne $Mode) { throw 'Authenticated service mode does not match request.' }
        $page = Invoke-WebRequest -Uri "$baseURL/" -UseBasicParsing -TimeoutSec 3
        if ($page.StatusCode -ne 200 -or $page.Content -notmatch '<html') { throw 'Embedded frontend unavailable.' }
        Write-Host "[Start] Ready: mode=$($status.mode) synthetic_demo=$($status.synthetic_demo) dashboard=$baseURL"
        Write-Host "[Start] MCP command: $binary serve --transport stdio --config `"$ConfigPath`""
        Write-Host '[Start] Management and agent tokens stay in separate local files; enter management token manually in dashboard.'
        return
    }
    Start-Sleep -Milliseconds 200
} while ([DateTime]::UtcNow -lt $deadline)
throw "Daemon readiness timed out. Inspect $stderrPath and verify ConfigPath, DataDir and ManagementPort agree."
