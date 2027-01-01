[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Setup,
    [Parameter(Mandatory)]
    [switch]$DisposableWindowsHost,
    [switch]$Interactive,
    [ValidatePattern('^[a-fA-F0-9]{40}$')]
    [string]$ExpectedSignerThumbprint,
    [ValidatePattern('^\d{1,3}\.\d{1,3}\.\d{1,5}$')]
    [string]$ExpectedVersion,
    [string]$UpgradeSetup,
    [ValidatePattern('^\d{1,3}\.\d{1,3}\.\d{1,5}$')]
    [string]$UpgradeVersion
)
. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
Assert-ElevatedWindows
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
function Get-AuthorizedSetup {
    param([Parameter(Mandatory)][string]$Path)
    $fullPath = (Resolve-Path -LiteralPath $Path).Path
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf) -or
        [IO.Path]::GetExtension($fullPath) -ine '.exe') {
        throw 'Select a Device Connect Setup EXE.'
    }
    if ($ExpectedSignerThumbprint) {
        $signature = Get-AuthenticodeSignature -LiteralPath $fullPath
        if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate -or
            $signature.SignerCertificate.Thumbprint -ine $ExpectedSignerThumbprint) {
            throw 'The installer signature did not match the authorized trusted signer.'
        }
    }
    return $fullPath
}

$setupPath = Get-AuthorizedSetup -Path $Setup
$upgradePath = $null
if ($UpgradeSetup -or $UpgradeVersion) {
    if (-not $UpgradeSetup -or -not $UpgradeVersion -or -not $ExpectedVersion -or
        [version]$UpgradeVersion -le [version]$ExpectedVersion) {
        throw 'Upgrade validation requires an explicit baseline version and a strictly newer Setup EXE and version.'
    }
    $upgradePath = Get-AuthorizedSetup -Path $UpgradeSetup
    if ($upgradePath -ieq $setupPath -or
        (Get-FileHash -LiteralPath $upgradePath -Algorithm SHA256).Hash -eq
        (Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash) {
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
    param([Parameter(Mandatory)][string]$Path, [string]$Operation)
    $arguments = @('/norestart')
    if (-not $Interactive) {
        $arguments += '/quiet'
        if ($Operation) { $arguments += $Operation }
    }
    $result = Start-Process -FilePath $Path -ArgumentList $arguments -PassThru
    try {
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
    finally { $result.Dispose() }
}

function Confirm-BootstrapInstalled {
    param([string]$Version)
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
}

function Confirm-Retention {
    if (-not (Test-Path -LiteralPath $marker -PathType Leaf) -or
        (Get-FileHash -LiteralPath $marker -Algorithm SHA256).Hash -ne $markerDigest) {
        throw 'The exact synthetic data retention marker was lost or changed.'
    }
}

$activeSetup = $setupPath
$activeVersion = $ExpectedVersion
$marker = Join-Path $RuntimeData 'synthetic-retention-probe.txt'
$failed = $false
try {
    Invoke-Setup -Path $activeSetup
    Confirm-BootstrapInstalled -Version $activeVersion
    [IO.File]::WriteAllText($marker, 'Device Connect synthetic installer retention probe')
    $markerDigest = (Get-FileHash -LiteralPath $marker -Algorithm SHA256).Hash

    if ($upgradePath) {
        Invoke-Setup -Path $upgradePath
        $activeSetup = $upgradePath
        $activeVersion = $UpgradeVersion
        Confirm-BootstrapInstalled -Version $activeVersion
        Confirm-Retention
        Write-Host "Windows Burn upgrade $ExpectedVersion to $UpgradeVersion passed with the exact retention marker."
    }

    Invoke-Setup -Path $activeSetup -Operation '/repair'
    Confirm-BootstrapInstalled -Version $activeVersion
    Confirm-Retention

    Invoke-Setup -Path $activeSetup -Operation '/uninstall'
    if ((Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath (Join-Path $install 'Desktop\DeviceConnect.Desktop.exe')) -or
        (Test-Path -LiteralPath (Join-Path $install 'Edge\DeviceConnect.Edge.WindowsService.exe'))) {
        throw 'Uninstall did not remove the expected service and binaries.'
    }
    Confirm-Retention

    Invoke-Setup -Path $activeSetup
    Confirm-BootstrapInstalled -Version $activeVersion
    Confirm-Retention
}
catch {
    $failed = $true
    throw
}
finally {
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        try { Invoke-Setup -Path $activeSetup -Operation '/uninstall' }
        catch {
            if (-not $failed) { throw }
            Write-Warning 'Cleanup could not uninstall Device Connect. Preserve the disposable host for diagnosis.'
        }
    }
}
$mode = if ($Interactive) { 'graphical' } else { 'unattended' }
Write-Host "Windows Burn $mode install, repair, uninstall, reinstall and storage retention passed."
