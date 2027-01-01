#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [switch]$DisposableWindowsHost,
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-f0-9]{64}$')]
    [string]$ExpectedAssignmentSha256,
    [Parameter(Mandatory)]
    [string]$EvidenceFile
)

if (-not $IsWindows) { throw 'Run the capture maintenance rehearsal on a disposable Windows host.' }
. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
Assert-ElevatedWindows
$PSNativeCommandUseErrorActionPreference = $false
if (-not $DisposableWindowsHost) { throw 'Use an isolated gateway with an approved synthetic instrument assignment.' }

$holdFile = Join-Path $RuntimeConfig 'capture-maintenance.hold'
if (Test-Path -LiteralPath $holdFile) { throw 'The isolated fixture already has a maintenance hold.' }
Wait-DeviceConnectServiceState Running
$service = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
$image = if ($service.PathName -match '^"([^"]+)"$') { $Matches[1] } else { $service.PathName }
$executable = Get-Item -LiteralPath $image
Assert-OrdinaryItem $executable.FullName
if ($executable -isnot [IO.FileInfo] -or $executable.Name -ine 'DeviceConnect.Edge.WindowsService.exe') {
    throw 'The installed service does not use the expected executable.'
}

function Read-Maintenance {
    param([switch]$Checkpoint)

    $command = if ($Checkpoint) { '--maintenance-journal-checkpoint' } else { '--maintenance-readiness' }
    $reply = & $executable.FullName $command $ExpectedAssignmentSha256
    $exitCode = $LASTEXITCODE
    $snapshot = $reply | ConvertFrom-Json -AsHashtable
    if ($snapshot -isnot [Collections.IDictionary] -or -not $snapshot.Contains('outcome') -or
        (($exitCode -eq 0) -ne ($snapshot.outcome -ceq 'DRAIN_OBSERVED'))) {
        throw 'The authenticated service did not return a consistent maintenance response.'
    }
    return $snapshot
}

function Wait-MaintenanceOutcome {
    param([string]$Outcome)

    $timeout = [Diagnostics.Stopwatch]::StartNew()
    do {
        $current = Read-Maintenance
        if ($current.outcome -ceq $Outcome) {
            if ($Outcome -ceq 'DRAIN_OBSERVED') {
                $current = Read-Maintenance -Checkpoint
                if ($current.outcome -ceq $Outcome -and $current.journalCheckpointSha256 -cmatch '^[a-f0-9]{64}$') {
                    return $current
                }
            } else {
                return $current
            }
        }
        if ($current.outcome -ceq 'CAPTURE_REVIEW_REQUIRED') {
            throw 'The journal has evidence requiring operator review.'
        }
        Start-Sleep -Milliseconds 500
    } while ($timeout.Elapsed.TotalSeconds -lt 90)
    throw "The gateway did not reach $Outcome before the rehearsal deadline."
}

$initial = Read-Maintenance
if ($initial.outcome -notin @('CAPTURE_SESSION_ACTIVE', 'CAPTURE_WORK_PENDING') -or
    $initial.uncertainCommands -ne 0 -or $initial.heldFrames -ne 0) {
    throw 'Use the approved active fixture assignment with no held frames or uncertain outcomes.'
}

$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EvidenceFile)
if ([IO.Path]::GetExtension($path) -ine '.json' -or
    -not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($path))) {
    throw 'Choose a new JSON evidence file in an existing directory.'
}

$output = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
$report = [ordered]@{
    schemaVersion = '1.0'
    assignmentSha256 = $ExpectedAssignmentSha256
    initialPendingReceipts = $initial.pendingReceipts
    initialUnsettledCommands = $initial.unsettledCommands
    startedAtUtc = [DateTimeOffset]::UtcNow.ToString('O')
    drainedAtUtc = $null
    restartDrainObservedAtUtc = $null
    restartJournalCheckpointMatched = $false
    resumedAtUtc = $null
    wrongAssignmentReleaseDenied = $false
    stage = 'hold'
    outcome = 'failed'
    holdDisposition = 'not-requested'
}
$holdAcquired = $false
try {
    & $executable.FullName --hold-capture-for-maintenance $ExpectedAssignmentSha256
    if ($LASTEXITCODE -ne 0) { throw 'The approved maintenance hold was refused.' }
    $holdAcquired = $true
    $report.holdDisposition = 'preserved'

    $report.stage = 'drain'
    $before = Wait-MaintenanceOutcome 'DRAIN_OBSERVED'
    $report.drainedAtUtc = $before.sampledAtUtc
    $report.stage = 'restart'
    Restart-Service -Name $ServiceName
    Wait-DeviceConnectServiceState Running
    $after = Wait-MaintenanceOutcome 'DRAIN_OBSERVED'
    $report.restartDrainObservedAtUtc = $after.sampledAtUtc
    if ($after.journalCheckpointSha256 -cne $before.journalCheckpointSha256) {
        throw 'The retained capture journal changed across the restart.'
    }
    $report.restartJournalCheckpointMatched = $true

    $report.stage = 'wrong-assignment'
    $bytes = [Text.Encoding]::ASCII.GetBytes("fixture-wrong-assignment-$ExpectedAssignmentSha256")
    $wrong = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    & $executable.FullName --release-capture-maintenance $wrong 2>$null
    if ($LASTEXITCODE -ne 1 -or (Read-Maintenance).outcome -cne 'DRAIN_OBSERVED') {
        throw 'The gateway did not refuse release of the hold for a different assignment.'
    }
    $report.wrongAssignmentReleaseDenied = $true

    $report.stage = 'resume'
    & $executable.FullName --release-capture-maintenance $ExpectedAssignmentSha256
    if ($LASTEXITCODE -ne 0) { throw 'Release of the approved maintenance hold failed.' }
    $report.holdDisposition = 'released'
    $report.resumedAtUtc = (Wait-MaintenanceOutcome 'CAPTURE_SESSION_ACTIVE').sampledAtUtc
    $report.outcome = 'passed'
} catch {
    if ($holdAcquired -and $report.holdDisposition -eq 'released') {
        & $executable.FullName --hold-capture-for-maintenance $ExpectedAssignmentSha256
        $report.holdDisposition = if ($LASTEXITCODE -eq 0) { 'preserved' } else { 'unverified' }
    }
    throw
} finally {
    $report.completedAtUtc = [DateTimeOffset]::UtcNow.ToString('O')
    try {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($report | ConvertTo-Json -Depth 4) + "`n")
        $output.Write($bytes, 0, $bytes.Length)
        $output.Flush($true)
    } finally {
        $output.Dispose()
    }
}

Write-Host 'Capture maintenance hold persisted across restart and the approved session resumed.'
