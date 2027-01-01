#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [switch]$AuthorizedMaintenance,
    [Parameter(Mandatory)]
    [string]$Setup,
    [Parameter(Mandatory)]
    [ValidatePattern('^\d{1,3}\.\d{1,3}\.\d{1,5}$')]
    [string]$Version,
    [Parameter(Mandatory)]
    [ValidatePattern('^(?:[a-f0-9]{40}|[a-f0-9]{64})$')]
    [string]$ExpectedSourceRevision,
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-fA-F0-9]{40}$')]
    [string]$ExpectedSignerThumbprint,
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-f0-9]{64}$')]
    [string]$ExpectedAssignmentSha256,
    [switch]$VerifyJournalContinuity,
    [string]$EvidenceFile
)

if (-not $IsWindows) { throw 'Run the signed pilot upgrade on Windows.' }
. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
. (Join-Path $PSScriptRoot 'windows-installer-candidate.ps1')
Assert-ElevatedWindows
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (-not $AuthorizedMaintenance) { throw 'Run during the authorized site maintenance window.' }

$candidate = Get-AuthorizedSetup -Path $Setup -Version $Version -ExpectedRevision $ExpectedSourceRevision `
    -SignerThumbprint $ExpectedSignerThumbprint -RequireManifest
$install = Join-Path $env:ProgramFiles 'Device Connect'
$edge = Join-Path $install 'Edge\DeviceConnect.Edge.WindowsService.exe'
Assert-OrdinaryItem $edge
$binaryInfo = (Get-Item -LiteralPath $edge).VersionInfo
$installed = [version]::new($binaryInfo.FileMajorPart, $binaryInfo.FileMinorPart, $binaryInfo.FileBuildPart)
if ([version]$Version -le $installed) { throw 'The upgrade candidate must be newer than the installed service.' }

$holdPath = Join-Path $RuntimeConfig 'capture-maintenance.hold'
foreach ($item in @($DataRoot, $RuntimeConfig, $holdPath)) { Assert-OrdinaryItem $item }

function Read-ApprovedDrain {
    $command = if ($VerifyJournalContinuity) { '--maintenance-journal-checkpoint' } else { '--maintenance-readiness' }
    $status = & $edge $command $ExpectedAssignmentSha256
    if ($LASTEXITCODE -ne 0 -or $null -eq $status) { return $null }
    $sample = $status | ConvertFrom-Json -AsHashtable
    if ($sample.outcome -cne 'DRAIN_OBSERVED') { return $null }
    if ($VerifyJournalContinuity -and $sample.journalCheckpointSha256 -cnotmatch '^[a-f0-9]{64}$') { return $null }
    return $sample
}

$evidence = [ordered]@{
    schemaVersion = '1.0'
    outcome = 'failed'
    stage = 'maintenance-hold'
    startedAtUtc = [DateTimeOffset]::UtcNow.ToString('O')
    assignmentSha256 = $ExpectedAssignmentSha256
    installedVersionBefore = $installed.ToString()
    candidateVersion = $Version
    candidateSourceRevision = $candidate.SourceRevision
    verifiedArtifacts = $candidate.Artifacts
    drainObservedBefore = $false
    setupExitCode = $null
    installedReleaseVerified = $false
    drainObservedAfter = $false
    journalContinuityRequested = [bool]$VerifyJournalContinuity
    journalCheckpointMatched = $null
}
$output = $null
if ($EvidenceFile) {
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EvidenceFile)
    if ([IO.Path]::GetExtension($path) -ine '.json' -or
        -not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($path))) {
        throw 'Choose a new JSON evidence file in an existing directory.'
    }
    $output = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
}

$guard = $null
try {
    # Let the service read the hold while preventing its replacement or removal during Setup.
    $guard = [IO.File]::Open($holdPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    if ($guard.Length -ne 64) { throw 'The maintenance hold is not the expected assignment digest.' }
    $holdBytes = [byte[]]::new(64)
    $guard.ReadExactly($holdBytes)
    if ([Text.Encoding]::ASCII.GetString($holdBytes) -cne $ExpectedAssignmentSha256) {
        throw 'The maintenance hold belongs to a different assignment.'
    }
    $evidence.stage = 'pre-upgrade-drain'
    Wait-DeviceConnectServiceState Running
    $setupLock = Open-VerifiedSetup -Candidate $candidate -SignerThumbprint $ExpectedSignerThumbprint
    $process = $null
    try {
        $before = Read-ApprovedDrain
        if ($null -eq $before) {
            if ($VerifyJournalContinuity) { throw 'The installed service must report a journal checkpoint under the approved drain before Setup.' }
            throw 'The approved assignment must report an authenticated drain under the maintenance hold before the upgrade.'
        }
        $evidence.drainObservedBefore = $true
        $evidence.stage = 'setup'
        $process = Start-Process -FilePath $candidate.Path -ArgumentList @('/quiet', '/norestart') -PassThru
        if (-not $process.WaitForExit(300000)) { throw 'Setup did not finish within five minutes. Keep the maintenance hold in place.' }
        $evidence.setupExitCode = $process.ExitCode
        if ($process.ExitCode -ne 0) { throw "Setup returned $($process.ExitCode). Keep the maintenance hold in place." }
    } finally {
        if ($process) { $process.Dispose() }
        $setupLock.Dispose()
    }

    $evidence.stage = 'installed-release'
    Wait-DeviceConnectServiceState Running
    Confirm-InstalledReleaseSource -InstallDirectory $install -Version $Version -SourceRevision $ExpectedSourceRevision
    $evidence.installedReleaseVerified = $true
    $evidence.stage = 'post-upgrade-drain'
    $timeout = [Diagnostics.Stopwatch]::StartNew()
    do {
        $after = Read-ApprovedDrain
        if ($null -ne $after) { break }
        Start-Sleep -Milliseconds 500
    } while ($timeout.Elapsed.TotalSeconds -lt 45)
    if ($null -eq $after) { throw 'The installed release did not confirm the expected maintenance hold and drain or requested journal checkpoint.' }
    $evidence.drainObservedAfter = $true
    if ($VerifyJournalContinuity) {
        $evidence.stage = 'journal-continuity'
        $evidence.journalCheckpointMatched = $after.journalCheckpointSha256 -ceq $before.journalCheckpointSha256
        if (-not $evidence.journalCheckpointMatched) {
            throw 'The retained capture journal changed across the upgrade. Keep the maintenance hold in place.'
        }
        Write-Host 'Verified that the retained capture journal checkpoint matched across the upgrade.'
    }
    $evidence.stage = 'complete'
    $evidence.outcome = 'passed'
    Write-Host "Verified Device Connect $Version at $ExpectedSourceRevision with the maintenance hold still active."
} finally {
    try {
        if ($output) {
            $evidence.completedAtUtc = [DateTimeOffset]::UtcNow.ToString('O')
            try {
                $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($evidence | ConvertTo-Json -Depth 5) + [Environment]::NewLine)
                $output.Write($bytes, 0, $bytes.Length)
                $output.Flush($true)
            } finally {
                $output.Dispose()
            }
        }
    } finally {
        if ($guard) { $guard.Dispose() }
    }
}
