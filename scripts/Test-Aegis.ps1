param(
    [string]$GoPath = "",
    [switch]$Race,
    [switch]$Verbose,
    [switch]$SkipFrontend
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $GoPath) {
    $command = Get-Command go -ErrorAction SilentlyContinue
    if ($command) { $GoPath=$command.Source }
    elseif (Test-Path -LiteralPath 'D:\GoToolchain\go\bin\go.exe') { $GoPath='D:\GoToolchain\go\bin\go.exe' }
    else { throw 'Go compiler unavailable.' }
}
Push-Location $repoRoot
try {
    $arguments = @('test','-p','1','-count=1','-timeout','180s')
    if ($Verbose) { $arguments += '-v' }
    if ($Race) {
        $cgo = & $GoPath env CGO_ENABLED
        if ($LASTEXITCODE -ne 0 -or $cgo.Trim() -ne '1') { throw 'RACE BLOCKED: CGO must be enabled with a supported C compiler. No race pass is claimed.' }
        $compiler = & $GoPath env CC
        if ($LASTEXITCODE -ne 0 -or -not (Get-Command $compiler -ErrorAction SilentlyContinue)) { throw 'RACE BLOCKED: configured C compiler unavailable.' }
        $arguments += '-race'
    }
    $arguments += './...'
    & $GoPath @arguments
    if ($LASTEXITCODE -ne 0) { throw 'Backend tests failed.' }
    # Timing availability is measured without race instrumentation. Functional
    # timeout behavior remains tested with a deterministic clock in both suites.
    & $GoPath test '-run=^$' '-bench=^BenchmarkLargeJSONDefaultDeadline$' '-benchtime=20x' ./internal/scanner
    if ($LASTEXITCODE -ne 0) { throw 'DLP wall-clock availability verification failed.' }
    & $GoPath vet ./...
    if ($LASTEXITCODE -ne 0) { throw 'Backend vet failed.' }
    if (-not $SkipFrontend) {
        $npm = Get-Command npm.cmd -ErrorAction SilentlyContinue
        if (-not $npm) { throw 'Frontend checks BLOCKED: npm.cmd unavailable.' }
        Push-Location (Join-Path $repoRoot 'web')
        try {
            foreach ($script in @('typecheck','test','build')) {
                & $npm.Source run $script
                if ($LASTEXITCODE -ne 0) { throw "Frontend $script failed." }
            }
        } finally { Pop-Location }
    }
    Write-Host '[Test] Requested checks passed. Browser E2E, fuzz campaigns and vulnerability scans are separate checks.'
} finally { Pop-Location }
