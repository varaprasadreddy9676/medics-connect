#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [switch]$DisposableWindowsHost,
    [Parameter(Mandatory)]
    [string]$EvidenceDirectory,
    [Parameter(Mandatory)]
    [ValidatePattern('^(0|[1-9][0-9]{0,3})(\.[0-9]{0,2}[1-9])?$')]
    [string]$CaptureRate,
    [Parameter(Mandatory)]
    [ValidateRange(1, 168)]
    [int]$OfflineHours,
    [ValidateRange(0, 300)]
    [int]$HeadroomPercent = 35,
    [long]$V2JournalLimitBytes,
    [long]$V2FreeSpaceReserveBytes,
    [ValidateRange(1, 8760)]
    [int]$V2RetentionHours
)

if (-not $IsWindows) { throw 'Run the preflight on an elevated disposable Windows x64 host.' }
. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
Assert-ElevatedWindows
$PSNativeCommandUseErrorActionPreference = $false
if (-not $DisposableWindowsHost -or (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -or
    (Test-Path -LiteralPath $DataRoot) -or (Test-Path -LiteralPath $BinaryRoot) -or
    (Get-LocalGroup -Name $OperatorGroup -ErrorAction SilentlyContinue) -or
    (Get-LocalGroup -Name $ReaderGroup -ErrorAction SilentlyContinue)) {
    throw 'Use a fresh disposable Windows x64 host without existing Device Connect services, files or local groups.'
}

$rate = [decimal]::Parse($CaptureRate, [Globalization.CultureInfo]::InvariantCulture)
if ($rate -lt 0.001 -or $rate -gt 1000) { throw 'Use a capture rate from 0.001 through 1000 records per second.' }

$configuredSpoolArgs = @()
if ($PSBoundParameters.ContainsKey('V2JournalLimitBytes') -or $PSBoundParameters.ContainsKey('V2FreeSpaceReserveBytes')) {
    if ($V2JournalLimitBytes -le 0 -or $V2FreeSpaceReserveBytes -le 0) {
        throw 'Supply both V2 journal limits from the approved assignment.'
    }
    $invariant = [Globalization.CultureInfo]::InvariantCulture
    $configuredSpoolArgs = @($V2JournalLimitBytes.ToString($invariant), $V2FreeSpaceReserveBytes.ToString($invariant))
}

if ($PSBoundParameters.ContainsKey('V2RetentionHours')) {
    if ($V2RetentionHours -lt $OfflineHours) { throw 'The retention horizon must include the outage window.' }
    $configuredSpoolArgs += @('--retention-hours', $V2RetentionHours.ToString([Globalization.CultureInfo]::InvariantCulture))
}

function Invoke-PilotDotNet {
    param([string[]]$Arguments)
    & dotnet @Arguments
    if ($LASTEXITCODE -ne 0) { throw "dotnet exited with code $LASTEXITCODE." }
}

function Invoke-PilotStage {
    param([string]$Name, [scriptblock]$Action)
    $stageTime = [Diagnostics.Stopwatch]::StartNew()
    $outcome = 'PASS'
    Write-Host "Running $Name"
    try { & $Action }
    catch {
        $outcome = 'FAIL'
        Write-Warning "$Name failed. $($_.Exception.Message)"
    }
    finally {
        $stageTime.Stop()
        $stages.Add([ordered]@{ name = $Name; outcome = $outcome; elapsedSeconds = [Math]::Round($stageTime.Elapsed.TotalSeconds, 3) })
    }
}

$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$evidence = [IO.Path]::GetFullPath($EvidenceDirectory, (Get-Location).ProviderPath)
if (Test-Path -LiteralPath $evidence) { throw 'Provide the path for a new evidence directory.' }
$stages = [Collections.Generic.List[object]]::new()
Push-Location -LiteralPath $repo
try {
    $revision = & git rev-parse --verify HEAD
    if ($LASTEXITCODE -ne 0 -or $revision -cnotmatch '^[a-f0-9]{40,64}$') { throw 'Use a Git checkout with a known source revision.' }
    $checkoutChanges = @(& git status --porcelain)
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the checkout status.' }
    $sdk = & dotnet --version
    if ($LASTEXITCODE -ne 0) { throw 'Install the .NET SDK pinned in global.json.' }

    New-Item -ItemType Directory -Path $evidence -ErrorAction Stop | Out-Null
    $startedUtc = [DateTimeOffset]::UtcNow
    $spoolEvidence = Join-Path $evidence 'capture-v2-spool.json'

    Invoke-PilotStage -Name 'captureRegression' -Action {
        Invoke-PilotDotNet -Arguments @('test', 'tests/Capture.Tests', '-c', 'Release', '-p:RestoreLockedMode=true')
    }
    Invoke-PilotStage -Name 'captureV2Spool' -Action {
        $probe = 'ops/scale/Edge.Spool.Probe'
        Invoke-PilotDotNet -Arguments @('build', $probe, '-c', 'Release', '-p:RestoreLockedMode=true')
        & dotnet "$probe/bin/Release/net10.0/Edge.Spool.Probe.dll" --capture-v2 500 4 $CaptureRate $OfflineHours $HeadroomPercent 0 @configuredSpoolArgs > $spoolEvidence
        $probeExit = $LASTEXITCODE
        $report = Get-Content -LiteralPath $spoolEvidence -Raw | ConvertFrom-Json -AsHashtable
        if ($report.measurement -cne 'SYNTHETIC_V2_ON_DEMAND_EDGE_SQLITE') { throw 'The V2 spool probe did not return its expected report.' }
        if ($probeExit -eq 1 -and $report.projection.fitsConfiguredRetention -eq $false) {
            throw 'The requested capture rate and retention window exceed the projected V2 journal limit. See capture-v2-spool.json.'
        }
        if ($probeExit -ne 0 -or $report.projection.fitsConfiguredRetention -ne $true) {
            throw 'The V2 spool probe did not confirm the requested outage and retention windows.'
        }
    }
    Invoke-PilotStage -Name 'enrollmentProtection' -Action {
        Invoke-PilotDotNet -Arguments @('run', '--project', 'tests/Windows.EnrollmentProbe', '-c', 'Release',
            '-p:RestoreLockedMode=true', '--', '--synthetic')
    }
    Invoke-PilotStage -Name 'installedService' -Action {
        & (Join-Path $PSScriptRoot 'test-windows-agent.ps1') -DisposableWindowsHost -VerifyEnrollmentChannel -VerifyMaintenanceBoundary
    }

    $passed = @($stages | Where-Object { $_.outcome -ne 'PASS' }).Count -eq 0
    $summary = [ordered]@{
        schemaVersion = '1.0'
        sourceRevision = $revision
        workingTreeHasChanges = $checkoutChanges.Count -gt 0
        dotnetSdk = $sdk
        windowsVersion = [Environment]::OSVersion.Version.ToString()
        startedAtUtc = $startedUtc.ToString('O')
        completedAtUtc = [DateTimeOffset]::UtcNow.ToString('O')
        passed = $passed
        stages = $stages.ToArray()
    }
    $summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidence 'windows-pilot-preflight.json') -Encoding utf8
    if (-not $passed) { throw 'Windows pilot preflight failed. See windows-pilot-preflight.json for stage results.' }
    Write-Host 'Windows pilot preflight passed. Stage results are in windows-pilot-preflight.json.'
}
finally {
    Pop-Location
}
