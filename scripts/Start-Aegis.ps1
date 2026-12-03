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

$checked = & $binary config check --config $ConfigPath
if ($LASTEXITCODE -ne 0) { throw 'Configuration validation failed; daemon was not started.' }
$effective = $checked | ConvertFrom-Json
if ($Mode -and $Mode -ne $effective.mode) { throw 'Mode differs from the selected configuration. Edit that configuration explicitly before starting the service and its MCP clients.' }
if ($PSBoundParameters.ContainsKey('DataDir') -and $DataDir -ne [IO.Path]::GetFullPath($effective.data_dir)) { throw 'DataDir differs from the selected configuration; refusing to use another instance state directory.' }
if ($PSBoundParameters.ContainsKey('ManagementPort') -and $ManagementPort -ne $effective.management_port) { throw 'ManagementPort differs from the selected configuration.' }
$DataDir = [IO.Path]::GetFullPath($effective.data_dir)
$ManagementPort = [int]$effective.management_port
if ($effective.management_addr -ne '127.0.0.1') { throw 'This lifecycle script supports management_addr 127.0.0.1; use the CLI daemon for other loopback addresses.' }

$statePath = Join-Path $DataDir 'service.json'
$tokenPath = Join-Path $DataDir 'mgmt-read.token'
$baseURL = "http://127.0.0.1:$ManagementPort"
function Read-ServiceStatus {
    if (-not (Test-Path -LiteralPath $tokenPath)) { return $null }
    $readToken = [IO.File]::ReadAllText($tokenPath).Trim()
    try { return Invoke-RestMethod -Uri "$baseURL/api/v1/status" -Headers @{Authorization="Bearer $readToken"} -TimeoutSec 2 -ErrorAction Stop }
    catch { return $null }
}
function Test-MCPReady {
    $frames = @(
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"aegis-startup-probe","version":"1"}}}',
        '{"jsonrpc":"2.0","method":"notifications/initialized"}',
        '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
    )
    $result = $frames | & $binary serve --transport stdio --config $ConfigPath 2> (Join-Path $DataDir 'service.mcp-probe.log')
    if ($LASTEXITCODE -ne 0) { throw 'Authenticated MCP readiness failed; inspect service.mcp-probe.log.' }
    $discovery = @($result | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.id -eq 2 })
    if ($discovery.Count -ne 1 -or -not $discovery[0].result -or $null -eq $discovery[0].result.tools) { throw 'MCP tool discovery readiness failed.' }
}
if (Test-Path -LiteralPath $statePath) {
    $state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    $existing = Get-Process -Id $state.process_id -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.Path -ne $binary -or $existing.StartTime.ToUniversalTime().ToString('o') -ne $state.start_time_utc) { throw 'PID state does not identify the original executable instance; inspect service.json before continuing.' }
        $status = Read-ServiceStatus
        if (-not $status) { throw 'Owned service is running but authenticated health is unavailable.' }
        if ($Mode -and $status.mode -ne $Mode) { throw 'Existing service mode differs from requested mode.' }
        Test-MCPReady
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
        $mcp = & $binary mcp config --config $ConfigPath
        if ($LASTEXITCODE -ne 0 -or -not ($mcp | ConvertFrom-Json).mcpServers.aegismcp) { throw 'MCP configuration readiness failed.' }
        Test-MCPReady
        Write-Host "[Start] Ready: mode=$($status.mode) version=$($status.version) synthetic_demo=$($status.synthetic_demo) dashboard=$baseURL"
        Write-Host '[Start] ENFORCEMENT_UNAVAILABLE: native network isolation is unavailable; Broker protects mediated operations only.'
        Write-Host "[Start] MCP command: $binary serve --transport stdio --config `"$ConfigPath`""
        Write-Host '[Start] Management and agent tokens stay in separate local files; enter management token manually in dashboard.'
        return
    }
    Start-Sleep -Milliseconds 200
} while ([DateTime]::UtcNow -lt $deadline)
throw "Daemon readiness timed out. Inspect $stderrPath and verify ConfigPath, DataDir and ManagementPort agree."
