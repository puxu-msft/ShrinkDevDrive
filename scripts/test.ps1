[CmdletBinding()]
param(
    [ValidateSet('All', 'Unit', 'Integration', 'ElevatedE2E', 'ElevatedDevDrive', 'Web')]
    [string]$Layer = 'All',

    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug',

    [switch]$NoBuild,

    [switch]$IncludeWeb,

    [switch]$Elevate,

    [string]$ResultsDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot '..')
$solutionPath = Join-Path $repoRoot 'ShrinkDevDrive.sln'
$webRoot = Join-Path $repoRoot 'src\ShrinkDevDrive.Web'

if ($Layer -eq 'Web' -or $IncludeWeb) {
    Write-Host "=== ShrinkDevDrive Web UI Tests (Vitest) ===" -ForegroundColor Cyan
    Push-Location $webRoot
    try {
        if (-not (Test-Path (Join-Path $webRoot 'node_modules'))) {
            & npm ci
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        if (-not $NoBuild) {
            & npm run build
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        & npm test
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    finally {
        Pop-Location
    }

    if ($Layer -eq 'Web') {
        exit 0
    }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$needsElevation = $Layer -in @('ElevatedE2E', 'ElevatedDevDrive')

Write-Host "=== ShrinkDevDrive Layered Test Runner ===" -ForegroundColor Cyan
Write-Host "Layer         : $Layer"
Write-Host "Configuration : $Configuration"
Write-Host "Administrator : $isAdmin"

if ($needsElevation -and -not $isAdmin) {
    if ($Elevate) {
        Write-Host "Launching an elevated PowerShell window for layer '$Layer'..." -ForegroundColor Yellow
        $argList = @(
            '-NoProfile',
            '-ExecutionPolicy', 'Bypass',
            '-File', "`"$PSCommandPath`"",
            '-Layer', $Layer,
            '-Configuration', $Configuration
        )
        if ($NoBuild) { $argList += '-NoBuild' }
        if ($ResultsDirectory) { $argList += @('-ResultsDirectory', "`"$ResultsDirectory`"") }
        $proc = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $argList -Wait -PassThru
        exit $proc.ExitCode
    }

    Write-Warning "Layer '$Layer' requires Administrator privileges. Tests will be explicitly reported as Skipped (never silent pass)."
    Write-Host "Tip: Run from an elevated PowerShell, or re-run with -Elevate: .\scripts\test.ps1 -Layer $Layer -Elevate" -ForegroundColor Yellow
}

$dotnetArgs = @(
    'test',
    $solutionPath,
    '--configuration', $Configuration,
    '--nologo',
    '--logger', 'console;verbosity=normal'
)

if ($NoBuild) {
    $dotnetArgs += '--no-build'
}

if ($Layer -ne 'All') {
    $dotnetArgs += @('--filter', "Layer=$Layer")
}

if ($ResultsDirectory) {
    New-Item -ItemType Directory -Path $ResultsDirectory -Force | Out-Null
    $trxName = "ShrinkDevDrive-$Layer-$Configuration.trx"
    $dotnetArgs += @('--results-directory', $ResultsDirectory, '--logger', "trx;LogFileName=$trxName")
}

Write-Host "Executing: dotnet $($dotnetArgs -join ' ')" -ForegroundColor DarkGray
& dotnet @dotnetArgs
exit $LASTEXITCODE
