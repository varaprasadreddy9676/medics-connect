[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Setup,
    [Parameter(Mandatory)]
    [switch]$DisposableWindowsHost,
    [switch]$Interactive,
    [switch]$RequireCandidateManifest,
    [ValidatePattern('^[a-fA-F0-9]{40}$')]
    [string]$ExpectedSignerThumbprint,
    [ValidatePattern('^\d{1,3}\.\d{1,3}\.\d{1,5}$')]
    [string]$ExpectedVersion,
    [ValidatePattern('^(?:[a-f0-9]{40}|[a-f0-9]{64})$')]
    [string]$ExpectedSourceRevision,
    [string]$UpgradeSetup,
    [ValidatePattern('^\d{1,3}\.\d{1,3}\.\d{1,5}$')]
    [string]$UpgradeVersion,
    [ValidatePattern('^(?:[a-f0-9]{40}|[a-f0-9]{64})$')]
    [string]$UpgradeSourceRevision,
    [string]$EvidenceFile
)
. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
Assert-ElevatedWindows
. (Join-Path $PSScriptRoot 'windows-installer-candidate.ps1')
$install = Join-Path $env:ProgramFiles 'Device Connect'
if (-not $DisposableWindowsHost -or (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -or
    (Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $DataRoot)) {
    throw 'Use a fresh disposable Windows x64 host without Device Connect data or services.'
}
if ($Interactive) {
    if (-not [Environment]::UserInteractive -or (Get-Process -Id $PID).SessionId -eq 0) {
        throw 'Graphical setup testing requires an interactive Windows session.'
    }
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
}
if ($RequireCandidateManifest -and (-not $ExpectedVersion -or -not $ExpectedSignerThumbprint)) {
    throw 'Candidate manifest verification requires the explicit installer version and trusted signer thumbprint.'
}
if (($ExpectedSourceRevision -or $UpgradeSourceRevision) -and -not $RequireCandidateManifest) {
    throw 'Source revision verification requires candidate manifests.'
}
if ($UpgradeSourceRevision -and -not $UpgradeSetup) {
    throw 'An expected upgrade revision requires an upgrade Setup EXE.'
}
$reportPath = $null
if ($EvidenceFile) {
    if (-not $RequireCandidateManifest) {
        throw 'Installer evidence requires candidate manifest verification.'
    }
    $reportPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EvidenceFile)
    if ([IO.Path]::GetExtension($reportPath) -ine '.json' -or (Test-Path -LiteralPath $reportPath) -or
        -not (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($reportPath)) -PathType Container)) {
        throw 'Choose a new JSON evidence file in an existing directory.'
    }
}
$baseline = Get-AuthorizedSetup -Path $Setup -Version $ExpectedVersion -ExpectedRevision $ExpectedSourceRevision `
    -SignerThumbprint $ExpectedSignerThumbprint -RequireManifest:$RequireCandidateManifest
$setupPath = $baseline.Path
$upgrade = $null
$upgradePath = $null
if ($UpgradeSetup -or $UpgradeVersion) {
    if (-not $UpgradeSetup -or -not $UpgradeVersion -or -not $ExpectedVersion -or
        [version]$UpgradeVersion -le [version]$ExpectedVersion) {
        throw 'Upgrade validation requires an explicit baseline version and a strictly newer Setup EXE and version.'
    }
    $upgrade = Get-AuthorizedSetup -Path $UpgradeSetup -Version $UpgradeVersion -ExpectedRevision $UpgradeSourceRevision `
        -SignerThumbprint $ExpectedSignerThumbprint -RequireManifest:$RequireCandidateManifest
    $upgradePath = $upgrade.Path
    if ($upgradePath -ieq $setupPath -or $upgrade.SetupSha256 -ceq $baseline.SetupSha256) {
        throw 'Upgrade validation requires two distinct Setup artifacts.'
    }
}
if (-not $ExpectedSignerThumbprint) {
    Write-Host 'Development artifact run. Trusted Authenticode verification requires the expected signer thumbprint.'
}


function Invoke-SetupButton {
    param([Diagnostics.Process]$Engine, [string]$Name, [int]$TimeoutSeconds)

    $type = [System.Windows.Automation.AutomationElement]
    $tree = [System.Windows.Automation.TreeScope]
    $root = $type::RootElement
    $button = [System.Windows.Automation.PropertyCondition]::new($type::NameProperty, $Name)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ($Engine.HasExited) { throw 'Setup exited before showing the expected graphical action.' }
        $related = @($Engine.Id)
        $related += @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($Engine.Id)" |
            ForEach-Object { $_.ProcessId })
        foreach ($relatedPid in $related) {
            $owned = [System.Windows.Automation.PropertyCondition]::new($type::ProcessIdProperty, [int]$relatedPid)
            $windows = $root.FindAll($tree::Children, $owned)
            foreach ($window in $windows) {
                if ($window.Current.IsOffscreen) { continue }
                foreach ($candidate in $window.FindAll($tree::Descendants, $button)) {
                    if (-not $candidate.Current.IsOffscreen -and $candidate.Current.IsEnabled -and
                        $candidate.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button) {
                        $candidate.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
                        return
                    }
                }
            }
        }
        Start-Sleep -Milliseconds 400
    } while ($clock.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    throw "The graphical setup did not expose its $Name action before the deadline."
}

function Invoke-Setup {
    param([Parameter(Mandatory)]$Candidate, [string]$Operation)
    $arguments = @('/norestart')
    if (-not $Interactive) {
        $arguments += '/quiet'
        if ($Operation) { $arguments += $Operation }
    }
    # Keep the confirmed bytes open without write or delete sharing through the Burn operation.
    $setupLock = Open-VerifiedSetup -Candidate $Candidate -SignerThumbprint $ExpectedSignerThumbprint
    $result = $null
    try {
        $result = Start-Process -FilePath $Candidate.Path -ArgumentList $arguments -PassThru
        if ($Interactive) {
            $action = switch ($Operation) {
                '/repair' { 'Repair' }
                '/uninstall' { 'Uninstall' }
                default { 'Install' }
            }
            Invoke-SetupButton -Engine $result -Name $action -TimeoutSeconds 30
            Invoke-SetupButton -Engine $result -Name 'Close' -TimeoutSeconds 240
        }
        if (-not $result.WaitForExit(300000)) { throw 'Windows Installer did not return a result within five minutes.' }
        if ($result.ExitCode -ne 0) { throw "Burn operation returned exit code $($result.ExitCode)." }
    }
    finally {
        if ($result) { $result.Dispose() }
        $setupLock.Dispose()
    }
}

function Confirm-BootstrapInstalled {
    param([string]$Version, [string]$SourceRevision)
    Wait-DeviceConnectServiceState Running
    $record = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
    $registry = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    if ($record.StartName -cne $ServiceAccount -or $record.StartMode -ne 'Auto' -or
        $registry.DelayedAutoStart -ne 1 -or
        -not (Test-Path -LiteralPath (Join-Path $install 'Desktop\DeviceConnect.Desktop.exe') -PathType Leaf) -or
        -not (Test-Path -LiteralPath (Join-Path $install 'Edge\DeviceConnect.Edge.WindowsService.exe') -PathType Leaf) -or
        -not (Test-Path -LiteralPath $RuntimeData -PathType Container)) {
        throw 'The Windows installation did not yield the expected self-contained binaries, service policy and protected data path.'
    }
    if ($Version) {
        foreach ($path in @('Desktop\DeviceConnect.Desktop.exe', 'Edge\DeviceConnect.Edge.WindowsService.exe')) {
            $versionInfo = (Get-Item -LiteralPath (Join-Path $install $path)).VersionInfo
            $installedVersion = [version]::new($versionInfo.FileMajorPart, $versionInfo.FileMinorPart, $versionInfo.FileBuildPart)
            if ($installedVersion -ne [version]$Version) {
                throw "The $path binary version differs from the expected installer version $Version."
            }
        }
    }
    if ($SourceRevision) {
        Confirm-InstalledReleaseSource -InstallDirectory $install -Version $Version -SourceRevision $SourceRevision
        $verifiedRevisions.Add($Version) | Out-Null
    }
}

function Confirm-Retention {
    if (-not (Test-Path -LiteralPath $marker -PathType Leaf) -or
        (Get-FileHash -LiteralPath $marker -Algorithm SHA256).Hash -ne $markerDigest) {
        throw 'The exact synthetic data retention marker was lost or changed.'
    }
}

function Confirm-Uninstalled {
    if ((Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath (Join-Path $install 'Desktop\DeviceConnect.Desktop.exe')) -or
        (Test-Path -LiteralPath (Join-Path $install 'Edge\DeviceConnect.Edge.WindowsService.exe'))) {
        throw 'Uninstall did not remove the expected service and binaries.'
    }
}

function Write-InstallerEvidence {
    param([string]$Path, [System.Collections.IDictionary]$Evidence)

    $temporary = Join-Path ([IO.Path]::GetDirectoryName($Path)) ('.dc-installer-' + [guid]::NewGuid().ToString('N') + '.tmp')
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Evidence | ConvertTo-Json -Depth 7) + [Environment]::NewLine)
    $created = $false
    try {
        $stream = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $created = $true
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        }
        finally { $stream.Dispose() }
        [IO.File]::Move($temporary, $Path, $false)
    }
    finally {
        if ($created) { [IO.File]::Delete($temporary) }
    }
}

$activeCandidate = $baseline
$activeVersion = $ExpectedVersion
$activeRevision = $baseline.SourceRevision
$verifiedRevisions = [Collections.Generic.HashSet[string]]::new()
$marker = Join-Path $RuntimeData 'synthetic-retention-probe.txt'
$markerDigest = $null
$completed = [System.Collections.Generic.List[string]]::new()
$startedAt = [DateTimeOffset]::UtcNow.ToString('o')
$mode = if ($Interactive) { 'graphical' } else { 'unattended' }
$failedStage = $null
$cleanup = 'not-required'
$stage = 'install'
try {
    Invoke-Setup -Candidate $activeCandidate
    Confirm-BootstrapInstalled -Version $activeVersion -SourceRevision $activeRevision
    [IO.File]::WriteAllText($marker, 'Device Connect synthetic installer retention probe')
    $markerDigest = (Get-FileHash -LiteralPath $marker -Algorithm SHA256).Hash
    $completed.Add($stage)

    if ($upgradePath) {
        $stage = 'upgrade'
        Invoke-Setup -Candidate $upgrade
        $activeCandidate = $upgrade
        $activeVersion = $UpgradeVersion
        $activeRevision = $upgrade.SourceRevision
        Confirm-BootstrapInstalled -Version $activeVersion -SourceRevision $activeRevision
        Confirm-Retention
        $completed.Add($stage)
        Write-Host "Windows Burn upgrade $ExpectedVersion to $UpgradeVersion passed with the exact retention marker."
    }

    $stage = 'repair'
    Invoke-Setup -Candidate $activeCandidate -Operation '/repair'
    Confirm-BootstrapInstalled -Version $activeVersion -SourceRevision $activeRevision
    Confirm-Retention
    $completed.Add($stage)

    $stage = 'uninstall'
    Invoke-Setup -Candidate $activeCandidate -Operation '/uninstall'
    Confirm-Uninstalled
    Confirm-Retention
    $completed.Add($stage)

    $stage = 'reinstall'
    Invoke-Setup -Candidate $activeCandidate
    Confirm-BootstrapInstalled -Version $activeVersion -SourceRevision $activeRevision
    Confirm-Retention
    $completed.Add($stage)
}
catch {
    $failedStage = $stage
    throw
}
finally {
    try {
        if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
            $cleanup = 'failed'
            Invoke-Setup -Candidate $activeCandidate -Operation '/uninstall'
            Confirm-Uninstalled
            if ($markerDigest) { Confirm-Retention }
            $cleanup = 'passed'
        }
    }
    catch {
        if (-not $failedStage) {
            $failedStage = 'cleanup'
            throw
        }
        Write-Warning 'Cleanup could not uninstall Device Connect. Preserve the disposable host for diagnosis.'
    }
    finally {
        if ($reportPath) {
            try {
                $report = [ordered]@{
                    schemaVersion = '1.0'
                    outcome = if ($failedStage) { 'failed' } else { 'passed' }
                    mode = $mode
                    windowsVersion = [Environment]::OSVersion.Version.ToString()
                    startedAtUtc = $startedAt
                    endedAtUtc = [DateTimeOffset]::UtcNow.ToString('o')
                    baseline = [ordered]@{
                        version = $baseline.Version
                        sourceRevision = $baseline.SourceRevision
                        sourceRevisionVerified = $verifiedRevisions.Contains($baseline.Version)
                        artifacts = $baseline.Artifacts
                    }
                    upgrade = if ($upgrade) {
                        [ordered]@{
                            version = $upgrade.Version
                            sourceRevision = $upgrade.SourceRevision
                            sourceRevisionVerified = $verifiedRevisions.Contains($upgrade.Version)
                            artifacts = $upgrade.Artifacts
                        }
                    } else { $null }
                    completedStages = $completed.ToArray()
                    failedStage = $failedStage
                    cleanup = $cleanup
                    syntheticRetentionSha256 = $markerDigest
                }
                Write-InstallerEvidence -Path $reportPath -Evidence $report
                Write-Host "Windows installer evidence saved to $reportPath."
            }
            catch {
                if (-not $failedStage) { throw }
                Write-Warning 'The installer evidence could not be saved. Keep the original test failure for diagnosis.'
            }
        }
    }
}
Write-Host "Windows Burn $mode install, repair, uninstall, reinstall and storage retention passed."
