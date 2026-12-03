# Build a reviewable Windows artifact; this script never publishes or commits.
param(
    [string]$GoPath = "",
    [string]$OutputDir = "",
    [string]$Version = "6.0.0-dev",
    [switch]$SkipFrontend
)
$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
if ($Version -notmatch '^[A-Za-z0-9.+-]+$') { throw "Invalid version label." }
if (-not $GoPath) {
    $goCommand = Get-Command go -ErrorAction SilentlyContinue
    if ($goCommand) { $GoPath = $goCommand.Source }
    elseif (Test-Path -LiteralPath 'D:\GoToolchain\go\bin\go.exe') { $GoPath = 'D:\GoToolchain\go\bin\go.exe' }
    else { throw "Go compiler unavailable. Install Go before building." }
}
if (-not (Test-Path -LiteralPath $GoPath -PathType Leaf)) { throw "Go compiler path is invalid." }
if (-not $OutputDir) { $OutputDir = Join-Path $repoRoot 'bin' }
$OutputDir = [IO.Path]::GetFullPath($OutputDir)
$savedEnvironment = @{}
foreach ($name in @('GOCACHE','GOOS','GOARCH')) { $savedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name,'Process') }
Push-Location $repoRoot
try {
    if (-not $env:GOCACHE) { $env:GOCACHE = Join-Path $repoRoot '.cache\go-build' }
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $goVersion = & $GoPath version
    if ($LASTEXITCODE -ne 0) { throw "go version failed." }
    Write-Host "[Build] $goVersion"
    $head = & git rev-parse HEAD
    if ($LASTEXITCODE -ne 0) { throw "Cannot establish source commit." }
    $dirtyPaths = @(& git status --porcelain)
    if ($LASTEXITCODE -ne 0) { throw "Cannot establish source working-tree state." }
    $dirty = $dirtyPaths.Count -gt 0
    $source = $head.Trim()
    if ($dirty) { $source += '+dirty' }

    if (-not $SkipFrontend) {
        $npm = Get-Command npm.cmd -ErrorAction SilentlyContinue
        if (-not $npm) { throw "npm.cmd unavailable; frontend build is blocked." }
        Push-Location (Join-Path $repoRoot 'web')
        try {
            & $npm.Source run typecheck
            if ($LASTEXITCODE -ne 0) { throw "Frontend typecheck failed." }
            & $npm.Source run test
            if ($LASTEXITCODE -ne 0) { throw "Frontend unit tests failed." }
            & $npm.Source run build
            if ($LASTEXITCODE -ne 0) { throw "Frontend build failed." }
        } finally { Pop-Location }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $repoRoot 'web\dist\index.html'))) {
        throw "Compiled dashboard missing; build frontend before embedding." 
    }
    # Package processes otherwise compete for the same finite DLP wall-clock
    # budgets. Keep packaging deterministic; individual concurrency tests and
    # the separate workload matrix retain their actual concurrent requests.
    & $GoPath test -p 1 -count=1 ./...
    if ($LASTEXITCODE -ne 0) { throw "Backend tests failed; artifact not rebuilt." }
    & $GoPath test '-run=^$' '-bench=^BenchmarkLargeJSONDefaultDeadline$' '-benchtime=20x' ./internal/scanner
    if ($LASTEXITCODE -ne 0) { throw 'Original DLP wall-clock availability expectation failed; artifact not rebuilt.' }
    & $GoPath vet ./...
    if ($LASTEXITCODE -ne 0) { throw "Backend vet failed; artifact not rebuilt." }
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
    $exe = Join-Path $OutputDir 'aegis.exe'
    & $GoPath build -trimpath -ldflags "-s -w -X main.version=$Version -X main.sourceCommit=$source" -o $exe ./cmd/aegis
    if ($LASTEXITCODE -ne 0) { throw "Go build failed." }
    $binaryVersion = & $exe version
    if ($LASTEXITCODE -ne 0 -or $binaryVersion.Trim() -ne "AegisMCP $Version source=$source") { throw "Built version does not match manifest source and version." }
    $moduleRows = @(& $GoPath list -m -f '{{.Path}}|{{.Version}}|{{.Indirect}}' all)
    if ($LASTEXITCODE -ne 0) { throw "Dependency inventory failed." }
    $modules = @($moduleRows | ForEach-Object {
        $parts = $_.Split('|')
        [ordered]@{ name=$parts[0]; version=$parts[1]; indirect=($parts[2] -eq 'true') }
    })
    $modules | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OutputDir 'dependency-inventory.json') -Encoding UTF8
    $packages = @()
    $relationships = @()
    for ($index=0; $index -lt $modules.Count; $index++) {
        $module = $modules[$index]
        $moduleVersion = $module.version
        if (-not $moduleVersion) { $moduleVersion = $Version }
        $id = "SPDXRef-Package-$index"
        $packages += [ordered]@{ SPDXID=$id; name=$module.name; versionInfo=$moduleVersion; downloadLocation='NOASSERTION'; filesAnalyzed=$false; licenseConcluded='NOASSERTION'; licenseDeclared='NOASSERTION'; copyrightText='NOASSERTION' }
        if ($index -eq 0) { $relationships += [ordered]@{ spdxElementId='SPDXRef-DOCUMENT'; relationshipType='DESCRIBES'; relatedSpdxElement=$id } }
        else { $relationships += [ordered]@{ spdxElementId='SPDXRef-Package-0'; relationshipType='DEPENDS_ON'; relatedSpdxElement=$id } }
    }
    [ordered]@{
        spdxVersion='SPDX-2.3'; dataLicense='CC0-1.0'; SPDXID='SPDXRef-DOCUMENT'; name="AegisMCP-$Version-Go-module-inventory"
        documentNamespace="https://aegismcp.local/sbom/$([guid]::NewGuid())"
        creationInfo=@{created=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ');creators=@('Tool: AegisMCP-Build')}
        comment='Go module inventory only; frontend lockfile is distributed separately. License and package-content review pending.'
        packages=$packages; relationships=$relationships
    } | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $OutputDir 'sbom.spdx.json') -Encoding UTF8
    Copy-Item -LiteralPath (Join-Path $repoRoot 'web\package-lock.json') -Destination (Join-Path $OutputDir 'frontend-package-lock.json')
    $sourceFiles = @(& git ls-files -c -o --exclude-standard | Sort-Object -Unique)
    if ($LASTEXITCODE -ne 0) { throw "Source inventory failed." }
    $sourceChecksums = @($sourceFiles | ForEach-Object {
        $path = Join-Path $repoRoot $_
        if (Test-Path -LiteralPath $path -PathType Leaf) { "{0}  {1}" -f (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Replace('\','/') }
    })
    $sourceChecksums | Set-Content -LiteralPath (Join-Path $OutputDir 'source-files.sha256') -Encoding UTF8
    [ordered]@{
        version=$Version; source_commit=$head.Trim(); working_tree_dirty=$dirty; embedded_source=$source
        platform='windows/amd64'; go_toolchain=$goVersion; built_at_utc=[DateTime]::UtcNow.ToString('o')
        binary_sha256=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
        source_inventory_sha256=(Get-FileHash -LiteralPath (Join-Path $OutputDir 'source-files.sha256') -Algorithm SHA256).Hash.ToLowerInvariant()
        frontend_rebuilt=(-not $SkipFrontend.IsPresent); backend_tests='PASS'; backend_vet='PASS'
        release_status='DEVELOPMENT_BUILD'; release_note='Build, tests and vet passed. Complete mediation, isolation, research and release security gates require independent verification.'
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OutputDir 'release-manifest.json') -Encoding UTF8
    @(
        '# AegisMCP development candidate',
        '',
        "Version: $Version",
        "Source: $source",
        '',
        'Classification: DEVELOPMENT_BUILD. This package is not a production-release certification.',
        '',
        'Installation: retain the source checkout and run scripts/Start-Aegis.ps1 -Mode broker after this build. Use scripts/Stop-Aegis.ps1 with the same DataDir for shutdown. No administrator account or Docker is required for Broker mode.',
        '',
        'The startup script validates the selected configuration, authenticates management and performs MCP initialization/discovery. Generate client JSON using aegis mcp config --config <selected-file>; preserve existing IDE entries. Keep role tokens and vault state private.',
        '',
        'Protection: only operations routed through the gateway are mediated. DPAPI protects at rest within the Windows user boundary. Job Objects supervise processes but do not provide native network filtering. Enforce activation is unavailable; no transparent TLS interception is supported.',
        '',
        'Limits: finite DLP/admission/content budgets can deny legitimate load; partial-secret and arbitrary cross-request fragment tracking are not guaranteed. Pending approvals are ephemeral. Unknown external writes must not be automatically retried.',
        '',
        'Verification: this build script runs ordinary backend/frontend checks. Browser, fuzz, race, workload, secret scanning, IDE interaction and release acceptance require separate evidence. Consult docs/V7_ENGINEERING_REPORT.md and docs/RELEASE_READINESS.md in the source checkout.',
        '',
        'Inventory: SPDX describes Go modules only, with NOASSERTION license fields. The frontend lockfile is included separately. No signed release or independent reproducible-build attestation is claimed.'
    ) | Set-Content -LiteralPath (Join-Path $OutputDir 'RELEASE_NOTES.md') -Encoding UTF8
    @('aegis.exe','release-manifest.json','dependency-inventory.json','sbom.spdx.json','frontend-package-lock.json','source-files.sha256','RELEASE_NOTES.md') | ForEach-Object {
        '{0}  {1}' -f (Get-FileHash -LiteralPath (Join-Path $OutputDir $_) -Algorithm SHA256).Hash.ToLowerInvariant(), $_
    } | Set-Content -LiteralPath (Join-Path $OutputDir 'CHECKSUMS.sha256') -Encoding ASCII
    Write-Host "[Build] $binaryVersion"
    Write-Host "[Build] Artifacts: $OutputDir; release status: DEVELOPMENT_BUILD."
} finally {
    Pop-Location
    foreach ($name in $savedEnvironment.Keys) { [Environment]::SetEnvironmentVariable($name,$savedEnvironment[$name],'Process') }
}
