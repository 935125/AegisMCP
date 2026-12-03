# Scan project source and reachable Git history. Reports are fully redacted;
# any candidate keeps the gate closed until separately reviewed.
param([string]$GitleaksPath = '', [string]$OutputDir = '')
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $GitleaksPath) {
    $scanner = Get-Command gitleaks -ErrorAction SilentlyContinue
    if (-not $scanner) { throw 'Gitleaks unavailable. Supply -GitleaksPath to a verified executable.' }
    $GitleaksPath = $scanner.Source
}
$GitleaksPath = [IO.Path]::GetFullPath($GitleaksPath)
if (-not (Test-Path -LiteralPath $GitleaksPath -PathType Leaf)) { throw 'Gitleaks executable unavailable.' }
if (-not $OutputDir) { $OutputDir = Join-Path $repoRoot 'artifacts\secret-scan' }
$OutputDir = [IO.Path]::GetFullPath($OutputDir)
New-Item -ItemType Directory -Force $OutputDir | Out-Null
Push-Location $repoRoot
try {
    $paths = @(& git ls-files -c -o --exclude-standard | Sort-Object -Unique)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot establish source inventory.' }
    $content = foreach ($path in $paths) {
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            "SOURCE_FILE: $path"
            [IO.File]::ReadAllText((Join-Path $repoRoot $path))
        }
    }
    # Windows PowerShell wraps native stderr in ErrorRecord objects. Preserve
    # the scanner's exit code and redacted diagnostics without treating its
    # normal progress output as an exception.
    $ErrorActionPreference = 'Continue'
    $sourceReport = Join-Path $OutputDir 'source.json'
    $historyReport = Join-Path $OutputDir 'history.json'
    $sourceArguments = @('stdin','--redact=100','--no-banner','--no-color','--ignore-gitleaks-allow','--report-format=json',("--report-path=$sourceReport"))
    $historyArguments = @('git','--redact=100','--no-banner','--no-color','--ignore-gitleaks-allow','--log-opts=--all','--report-format=json',("--report-path=$historyReport"),'.')
    $content | & $GitleaksPath @sourceArguments 2> (Join-Path $OutputDir 'source.log')
    $sourceExit = $LASTEXITCODE
    & $GitleaksPath @historyArguments 2> (Join-Path $OutputDir 'history.log')
    $historyExit = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if (-not (Test-Path -LiteralPath $sourceReport) -or -not (Test-Path -LiteralPath $historyReport)) { throw 'Secret scan did not produce both reports; scanner invocation failed. No clean result is claimed.' }
    $sourceFindings = [IO.File]::ReadAllText($sourceReport) | ConvertFrom-Json
    $historyFindings = [IO.File]::ReadAllText($historyReport) | ConvertFrom-Json
    $sourceCandidates = @($sourceFindings).Count
    $historyCandidates = @($historyFindings).Count
    [ordered]@{source_exit=$sourceExit;history_exit=$historyExit;source_files=$paths.Count;source_candidates=$sourceCandidates;history_candidates=$historyCandidates;redaction_percent=100} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputDir 'summary.json') -Encoding UTF8
    if ($sourceExit -ne 0 -or $historyExit -ne 0) { throw "Secret scan gate closed: source=$sourceExit history=$historyExit. Review redacted reports in $OutputDir. No candidates were suppressed." }
    Write-Host '[Secrets] Source and reachable-history scans passed.'
} finally { Pop-Location }
