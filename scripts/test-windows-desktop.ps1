[CmdletBinding()]
param(
    [string]$DesktopPath = (Join-Path $env:ProgramFiles 'Device Connect\Desktop\DeviceConnect.Desktop.exe'),
    [switch]$Lifecycle,
    [switch]$DisposableWindowsHost,
    [switch]$RequireDelegatedRole,
    [switch]$CaptureScreenshots,
    [switch]$MeasureRefreshPerformance,
    [string]$SyntheticProvisioningPackage,
    [string]$UnusableClientPackage,
    [guid]$ExpectedCaptureCommand = [Guid]::Empty,
    [ValidateSet('COMPLETED', 'UNCERTAIN')]
    [string]$ExpectedCaptureState = 'COMPLETED'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'assert-windows-interactive-desktop.ps1')
if (($Lifecycle -or $SyntheticProvisioningPackage) -and -not $DisposableWindowsHost) {
    throw 'Lifecycle verification is restricted to the explicitly selected disposable Windows workstation.'
}
if ($RequireDelegatedRole) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        $role = [Security.Principal.NTAccount]::new($env:COMPUTERNAME, 'DeviceConnect Service Operators')
        $roleSid = $role.Translate([Security.Principal.SecurityIdentifier])
        if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
            -not $principal.IsInRole($roleSid)) {
            throw 'Use a non-elevated test user with the actual local Device Connect Service Operators grant.'
        }
    }
    finally { $identity.Dispose() }
}

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$automation = [System.Windows.Automation.AutomationElement]
$scope = [System.Windows.Automation.TreeScope]
$root = $automation::RootElement
$performanceFile = $null
if ($MeasureRefreshPerformance) {
    if (-not $DisposableWindowsHost -or $Lifecycle -or $ExpectedCaptureCommand -ne [Guid]::Empty -or
        -not $SyntheticProvisioningPackage -or -not $UnusableClientPackage -or $env:GITHUB_ACTIONS -ne 'true' -or
        -not $env:RUNNER_TEMP) {
        throw 'Refresh timings are available only in the disposable hosted synthetic first-run probe.'
    }
    $runnerTemp = Get-Item -LiteralPath $env:RUNNER_TEMP
    if (-not $runnerTemp.PSIsContainer -or ($runnerTemp.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The runner timing directory is unavailable.'
    }
    $performanceFile = Join-Path $runnerTemp.FullName 'dc-wpf-refresh-timings.json'
    if (Test-Path -LiteralPath $performanceFile) { throw 'Refresh timing evidence must be fresh.' }
}
$screenshotDirectory = $null
if ($CaptureScreenshots) {
    if (-not $DisposableWindowsHost -or $Lifecycle -or $ExpectedCaptureCommand -ne [Guid]::Empty -or
        -not $SyntheticProvisioningPackage -or -not $UnusableClientPackage -or $env:GITHUB_ACTIONS -ne 'true' -or
        -not $env:RUNNER_TEMP) {
        throw 'Screenshot evidence is available only in the disposable hosted synthetic first-run probe.'
    }
    $runnerTemp = Get-Item -LiteralPath $env:RUNNER_TEMP
    if (-not $runnerTemp.PSIsContainer -or ($runnerTemp.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The runner screenshot directory is unavailable.'
    }
    $screenshotDirectory = Join-Path $runnerTemp.FullName 'dc-wpf-first-run-evidence'
    if (Test-Path -LiteralPath $screenshotDirectory) {
        throw 'The screenshot evidence directory must be fresh.'
    }
    New-Item -Path $screenshotDirectory -ItemType Directory | Out-Null
    try {
        Add-Type -AssemblyName System.Drawing
        Add-Type -Path (Join-Path $PSScriptRoot 'windows-wpf-evidence.cs') -ReferencedAssemblies @('System.Drawing', 'System.Core')
    }
    catch {
        Write-Warning 'UNVERIFIED screenshots: the window renderer could not be loaded.'
        $screenshotDirectory = $null
    }
}
$exe = (Resolve-Path -LiteralPath $DesktopPath).Path
$process = Start-Process -FilePath $exe -PassThru

function Find-DesktopElement {
    param([string]$Id, [string]$Text, [int]$TimeoutSeconds = 20, [switch]$RequireEnabled, [switch]$RequireFocus)

    $processMatch = [System.Windows.Automation.PropertyCondition]::new($automation::ProcessIdProperty, $process.Id)
    $idMatch = [System.Windows.Automation.PropertyCondition]::new($automation::AutomationIdProperty, $Id)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ($process.HasExited) { throw 'The desktop closed before yielding the expected observation.' }
        foreach ($window in $root.FindAll($scope::Children, $processMatch)) {
            $candidate = $window.FindFirst($scope::Descendants, $idMatch)
            if ($candidate -and (-not $Text -or $candidate.Current.Name.Contains($Text)) -and
                (-not $RequireEnabled -or $candidate.Current.IsEnabled) -and
                (-not $RequireFocus -or $candidate.Current.HasKeyboardFocus)) { return $candidate }
        }
        Start-Sleep -Milliseconds 200
    } while ($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    throw "The desktop did not yield the expected $Id state."
}

function Save-WpfCheckpoint {
    param(
        [Parameter(Mandatory)][ValidateSet('01-status', '02-stop-confirmation', '03-signed-key-hold',
            '04-signed-preview', '05-effective-binding')][string]$Checkpoint,
        [Parameter(Mandatory)]$Element
    )

    if (-not $screenshotDirectory) { return }
    $title = switch ($Checkpoint) {
        '02-stop-confirmation' { 'Stop Device Connect Edge' }
        '04-signed-preview' { 'Synthetic first-run setup' }
        default { 'Device Connect' }
    }
    $window = $Element
    try {
        while ($window -and $window.Current.ProcessId -eq $process.Id) {
            if ($window.Current.ControlType -eq [System.Windows.Automation.ControlType]::Window) {
                if ($window.Current.Name -ne $title) { break }
                $destination = Join-Path $screenshotDirectory ($Checkpoint + '.png')
                $handle = [IntPtr]::new([int]$window.Current.NativeWindowHandle)
                $result = [DeviceConnect.DesktopTest.WpfEvidence]::Save($handle,
                    [uint32]$process.Id, $title, $destination)
                if ($result -eq 'CAPTURED') { Write-Host "WPF screenshot captured: $Checkpoint." }
                else { Write-Warning "UNVERIFIED screenshot ${Checkpoint}: $result." }
                return
            }
            $window = [System.Windows.Automation.TreeWalker]::RawViewWalker.GetParent($window)
        }
        Write-Warning "UNVERIFIED screenshot ${Checkpoint}: owned WPF window could not be identified."
    }
    catch {
        Write-Warning "UNVERIFIED screenshot ${Checkpoint}: window rendering or staging failed."
    }
}

function Invoke-DesktopButton {
    param([string]$Id)

    $button = Find-DesktopElement -Id $Id -RequireEnabled
    if (-not $button.Current.IsKeyboardFocusable -or -not $button.Current.IsEnabled) {
        throw "The $Id button was not keyboard-operable."
    }
    if ($button.Current.IsOffscreen) { $button.SetFocus() }
    $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
}

function Measure-AuthenticatedRefresh {
    param([Parameter(Mandatory)]$ScmStatus)

    $sample = Find-DesktopElement -Id AuthenticatedStatusSample -Text 'Sampled at '
    $window = [System.Windows.Automation.TreeWalker]::RawViewWalker.GetParent($ScmStatus)
    while ($window -and $window.Current.ProcessId -eq $process.Id -and
        $window.Current.ControlType -ne [System.Windows.Automation.ControlType]::Window) {
        $window = [System.Windows.Automation.TreeWalker]::RawViewWalker.GetParent($window)
    }
    if (-not $window -or $window.Current.ProcessId -ne $process.Id -or $window.Current.Name -ne 'Device Connect') {
        throw 'The measured WPF window does not belong to the disposable desktop process.'
    }
    $bounds = $window.Current.BoundingRectangle
    if ($bounds.IsEmpty -or $bounds.Width -le 0 -or $bounds.Height -le 0) {
        throw 'The measured WPF window has no visible bounds.'
    }

    $culture = [Globalization.CultureInfo]::InvariantCulture
    $marker = '^On-demand authenticated sample at (.+)$'
    $previous = [DateTimeOffset]::MinValue
    $timings = @(foreach ($index in 1..30) {
        $button = Find-DesktopElement -Id RefreshStatus -RequireEnabled
        if ($button.Current.IsOffscreen -or -not $button.Current.IsKeyboardFocusable) {
            throw 'The measured Refresh action is not a visible keyboard-operable command.'
        }
        $invoke = $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
        $requested = [DateTimeOffset]::UtcNow
        $elapsed = [Diagnostics.Stopwatch]::StartNew()
        $invoke.Invoke()
        $visibleMilliseconds = $null
        do {
            $state = $sample.Current
            if (-not $state.IsOffscreen -and $state.Name.StartsWith('Sampled at ') -and $state.HelpText -match $marker) {
                $stamp = [DateTimeOffset]::ParseExact($Matches[1], 'O', $culture)
                $visibleSample = 'Sampled at ' + $stamp.ToLocalTime().ToString('HH:mm:ss.fff', $culture)
                if ($stamp -ge $requested -and $stamp -gt $previous -and $state.Name -eq $visibleSample -and
                    $ScmStatus.Current.Name -eq 'Local service reachable') {
                    $visibleMilliseconds = $elapsed.Elapsed.TotalMilliseconds
                    $previous = $stamp
                    break
                }
            }
            Start-Sleep -Milliseconds 10
        } while ($elapsed.Elapsed.TotalSeconds -lt 5)
        if ($null -eq $visibleMilliseconds) {
            throw "Refresh invocation $index did not yield a distinct visible authenticated on-demand sample."
        }
        [Math]::Round($visibleMilliseconds, 3)
    })

    $warm = @($timings | Select-Object -Skip 1 | Sort-Object)
    $report = [ordered]@{
        schemaVersion = 1
        workload = 'Synthetic Windows first-run development service, before assignment, without simulator or cloud traffic'
        measurement = 'Visible authenticated WPF status sample observed by UI Automation after real Refresh Invoke'
        observation = 'Monotonic elapsed time includes UI Automation overhead and 10 ms requested polling delays; the first invocation follows application startup and its initial automatic sample.'
        windowsVersion = [Environment]::OSVersion.Version.ToString()
        windowBoundsPixels = @{ width = [int]$bounds.Width; height = [int]$bounds.Height }
        sampleCount = $timings.Count
        warmSampleCount = $warm.Count
        firstMs = $timings[0]
        warmPercentileMethod = 'nearest-rank'
        warmMs = @{
            p50 = $warm[([int][Math]::Ceiling(0.50 * $warm.Count) - 1)]
            p95 = $warm[([int][Math]::Ceiling(0.95 * $warm.Count) - 1)]
            p99 = $warm[([int][Math]::Ceiling(0.99 * $warm.Count) - 1)]
        }
        samplesMs = $timings
    }
    $json = $report | ConvertTo-Json -Depth 4
    $file = [IO.FileStream]::new($performanceFile, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $file.Write($bytes, 0, $bytes.Length)
    }
    finally { $file.Dispose() }
    Write-Host 'Measured 30 distinct UI Automation Refresh invocations on the synthetic first-run service.'
}

function Invoke-ConfirmedMaintenance {
    param(
        [Parameter(Mandatory)][ValidateSet('Stop', 'Restart')][string]$Action,
        [switch]$Cancel
    )

    Write-Host "WPF maintenance checkpoint: requesting $Action."
    Invoke-DesktopButton -Id "${Action}Service"
    Find-DesktopElement -Id 'MaintenanceConfirmationImpact' -Text 'Device acquisition will' | Out-Null
    $confirm = Find-DesktopElement -Id ConfirmMaintenanceConfirmation -Text "$Action service"
    if (-not $confirm.Current.IsKeyboardFocusable -or -not $confirm.Current.IsEnabled) {
        throw "WPF $Action confirmation did not expose a keyboard-operable action."
    }
    if ($Cancel) {
        $cancelButton = Find-DesktopElement -Id CancelMaintenanceConfirmation -RequireFocus
        Save-WpfCheckpoint -Checkpoint '02-stop-confirmation' -Element $cancelButton
        Invoke-DesktopButton -Id CancelMaintenanceConfirmation
        Find-DesktopElement -Id "${Action}Service" -RequireEnabled | Out-Null
        if ((Get-Service -Name DeviceConnectEdge).Status -ne 'Running') {
            throw 'Cancel changed the running service.'
        }
        Write-Host "WPF maintenance checkpoint: canceled $Action and observed the service still running."
        return
    }

    $confirm.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
    Write-Host "WPF maintenance checkpoint: invoked the accessible confirmation for $Action."
}

function Read-ReceiptText {
    param([string]$Path)

    $file = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        [IO.FileShare]'ReadWrite,Delete')
    try {
        $reader = [IO.StreamReader]::new($file)
        try { return $reader.ReadToEnd() }
        finally { $reader.Dispose() }
    }
    finally { $file.Dispose() }
}

function Select-ProvisioningZip {
    param([Parameter(Mandatory)][string]$Package)

    if (-not ('DeviceConnect.DesktopTest.FilePicker' -as [type])) {
        Add-Type -Path (Join-Path $PSScriptRoot 'windows-file-picker-probe.cs')
    }
    $path = (Resolve-Path -LiteralPath $Package).Path
    if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or [IO.Path]::GetExtension($path) -ne '.zip') {
        throw 'The chooser probe requires an existing synthetic ZIP fixture.'
    }

    Invoke-DesktopButton -Id ChooseProvisioningPackage
    $picker = [DeviceConnect.DesktopTest.FilePicker]
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $dialog = [IntPtr]::Zero
    do {
        if ($process.HasExited) { throw 'Desktop exited while opening the graphical package chooser.' }
        $dialog = $picker::FindOwned([uint32]$process.Id)
        if ($dialog -ne [IntPtr]::Zero) { break }
        Start-Sleep -Milliseconds 150
    } while ($watch.Elapsed.TotalSeconds -lt 15)
    if ($dialog -eq [IntPtr]::Zero) { throw 'The signed-package chooser did not expose its owned Win32 dialog.' }
    Write-Host 'WPF chooser checkpoint: found the exact native dialog owned by synthetic first-run setup.'

    if (-not $picker::TryFocus([uint32]$process.Id, $dialog) -or -not $picker::FocusFileName([uint32]$process.Id, $dialog)) {
        throw 'The exact native chooser could not receive the File name mnemonic in the foreground.'
    }
    $watch.Restart()
    $edit = [IntPtr]::Zero
    do {
        $candidate = $picker::FocusedEdit([uint32]$process.Id, $dialog)
        if ($candidate -ne [IntPtr]::Zero) {
            if ($picker::HasFileNameControlId($dialog, $candidate)) {
                $edit = $candidate
                break
            }
            try {
                $focused = $automation::FromHandle($candidate)
                if ($focused -and $focused.Current.ProcessId -eq $process.Id -and
                    $focused.Current.ControlType -eq [System.Windows.Automation.ControlType]::Edit -and
                    $focused.Current.Name -match '^File name:?$') {
                    $edit = $candidate
                    break
                }
            }
            catch [System.Windows.Automation.ElementNotAvailableException] {
                # The chooser can recreate its editable control while changing focus.
            }
        }
        Start-Sleep -Milliseconds 100
    } while ($watch.Elapsed.TotalSeconds -lt 5)
    if ($edit -eq [IntPtr]::Zero) { throw 'The foreground native chooser did not expose a verified focused File name edit.' }
    if (-not $picker::TypePath([uint32]$process.Id, $dialog, $edit, $path)) {
        throw 'The native chooser lost the verified File name focus or rejected keyboard input.'
    }
    $watch.Restart()
    do {
        if ($picker::MatchesPath([uint32]$process.Id, $dialog, $edit, $path)) { break }
        Start-Sleep -Milliseconds 100
    } while ($watch.Elapsed.TotalSeconds -lt 5)
    if (-not $picker::Submit([uint32]$process.Id, $dialog, $edit, $path)) {
        throw 'The exact fixture path was not observed in the focused File name edit before submission.'
    }
    $watch.Restart()
    do {
        if ($picker::FindOwned([uint32]$process.Id) -eq [IntPtr]::Zero) {
            Write-Host 'WPF chooser checkpoint: submitted the verified fixture through the native chooser.'
            return
        }
        Start-Sleep -Milliseconds 150
    } while ($watch.Elapsed.TotalSeconds -lt 10)
    throw 'The owned native file dialog stayed open after submitting the exact fixture path.'
}

try {
    $initialStatus = Find-DesktopElement -Id ScmStatus -Text 'Local service reachable'
    if ($MeasureRefreshPerformance) {
        Find-DesktopElement -Id AssignmentStatus -Text 'Assignment needed' | Out-Null
        Measure-AuthenticatedRefresh -ScmStatus $initialStatus
    }
    Save-WpfCheckpoint -Checkpoint '01-status' -Element $initialStatus
    Invoke-DesktopButton -Id RefreshStatus
    Write-Host 'WPF checkpoint: desktop presented authenticated local service status.'

    if ($ExpectedCaptureCommand -ne [Guid]::Empty) {
        Find-DesktopElement -Id CaptureState -Text $ExpectedCaptureCommand.ToString('D') -TimeoutSeconds 90 | Out-Null
        $reported = Find-DesktopElement -Id CaptureState -Text $ExpectedCaptureState -TimeoutSeconds 90
        if (-not $reported.Current.Name.Contains($ExpectedCaptureCommand.ToString('D'))) {
            throw 'The reported terminal capture state did not belong to the expected exact command.'
        }
        if ($ExpectedCaptureState -eq 'COMPLETED') {
            Find-DesktopElement -Id CaptureEvidence -Text 'Cloud accepted the exact correlated evidence.' | Out-Null
        }
        Write-Host "The native Desktop showed the exact scoped capture command in state $ExpectedCaptureState."
    }

    if ($Lifecycle) {
        Find-DesktopElement -Id AssignmentStatus -Text 'Assignment needed' | Out-Null
        Invoke-ConfirmedMaintenance -Action Stop
        Find-DesktopElement -Id MaintenanceStatus -Text 'Windows confirmed that the service stopped.' -TimeoutSeconds 40 | Out-Null
        if ((Get-Service -Name DeviceConnectEdge).Status -ne 'Stopped') {
            throw 'The graphical stop was reported without a distinct observed SCM stop.'
        }

        Invoke-DesktopButton -Id StartService
        Find-DesktopElement -Id MaintenanceStatus -Text 'local status responded.' -TimeoutSeconds 40 | Out-Null
        Find-DesktopElement -Id ScmStatus -Text 'Local service reachable' | Out-Null

        $oldService = Get-CimInstance Win32_Service -Filter "Name='DeviceConnectEdge'"
        $operations = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'DeviceConnect\operations'
        $latest = Join-Path $operations 'latest'
        $previous = Read-ReceiptText $latest
        Invoke-ConfirmedMaintenance -Action Restart
        $watch = [Diagnostics.Stopwatch]::StartNew()
        do {
            $pointer = Read-ReceiptText $latest
            if ($pointer -ne $previous) { break }
            Start-Sleep -Milliseconds 150
        } while ($watch.Elapsed.TotalSeconds -lt 5)
        if ($pointer -eq $previous -or $pointer -notmatch '^[0-9a-f]{32}$') {
            throw 'The desktop did not record the distinct graphical restart request.'
        }
        $receipt = Join-Path $operations ($pointer + '.json')
        $process.CloseMainWindow() | Out-Null
        if (-not $process.WaitForExit(10000)) { throw 'The native desktop did not close during maintenance.' }

        $watch = [Diagnostics.Stopwatch]::StartNew()
        $operation = $null
        do {
            $operation = Read-ReceiptText $receipt | ConvertFrom-Json
            if ($operation.state -eq 'Succeeded') { break }
            Start-Sleep -Milliseconds 200
        } while ($watch.Elapsed.TotalSeconds -lt 65)
        $newService = Get-CimInstance Win32_Service -Filter "Name='DeviceConnectEdge'"
        if ($null -eq $operation -or $operation.action -ne 'Restart' -or $operation.state -ne 'Succeeded' -or
            $operation.evidence -ne 'WINDOWS_RUNNING_AND_STATUS_VERIFIED' -or
            $newService.State -ne 'Running' -or $newService.ProcessId -eq $oldService.ProcessId) {
            throw 'Restart did not produce a durable operation receipt and a newly running Windows service after the UI closed.'
        }

        $process.Dispose()
        $process = $null
        $process = Start-Process -FilePath $exe -PassThru
        Find-DesktopElement -Id MaintenanceStatus -Text 'local status responded.' | Out-Null
        Write-Host 'The native desktop verified actual Windows start, stop, and restart, including receipt recovery after closing.'
    }

    if ($SyntheticProvisioningPackage) {
        Find-DesktopElement -Id AssignmentStatus -Text 'Assignment needed' | Out-Null
        Invoke-ConfirmedMaintenance -Action Stop -Cancel
        Invoke-ConfirmedMaintenance -Action Stop
        Find-DesktopElement -Id MaintenanceStatus -Text 'Windows confirmed that the service stopped.' -TimeoutSeconds 40 | Out-Null

        if ($UnusableClientPackage) {
            Write-Host 'WPF first-run checkpoint: opening the signed fixture that has no usable client key.'
            Invoke-DesktopButton -Id OpenProvisioning
            Find-DesktopElement -Id StagedPackageStatus -Text 'Staging is empty.' | Out-Null
            Select-ProvisioningZip -Package $UnusableClientPackage
            Find-DesktopElement -Id ProvisioningPreview -Text 'Signature verified' | Out-Null
            Find-DesktopElement -Id StagedPackageStatus -Text 'Staging is empty.' | Out-Null
            Invoke-DesktopButton -Id StageProvisioningPackage
            Find-DesktopElement -Id ProvisioningFeedback -Text 'Package staged.' | Out-Null
            Find-DesktopElement -Id StagedPackageStatus -Text 'The selected package is staged.' | Out-Null
            Invoke-DesktopButton -Id CloseProvisioning
            Invoke-DesktopButton -Id StartService
            $hold = Find-DesktopElement -Id AssignmentStatus -Text 'Assignment refused' -TimeoutSeconds 40
            $recovery = Find-DesktopElement -Id EffectiveBinding -Text 'The client certificate for this assignment is unavailable.'
            if (-not $recovery.Current.Name.Contains('Ask a Windows administrator to verify the approved certificate') -or
                -not $recovery.Current.Name.Contains('private key, then restart Edge.')) {
                throw 'The certificate refusal did not provide administrator recovery guidance in the capture card.'
            }
            if (Test-Path -LiteralPath (Join-Path $env:ProgramData 'DeviceConnectEdge\data\effective-assignment.zip')) {
                throw 'A signed assignment with no usable client key became durable.'
            }
            Save-WpfCheckpoint -Checkpoint '03-signed-key-hold' -Element $hold
            Invoke-ConfirmedMaintenance -Action Stop
            Find-DesktopElement -Id MaintenanceStatus -Text 'Windows confirmed that the service stopped.' -TimeoutSeconds 40 | Out-Null
            Write-Host 'The service refused a validly signed package with no usable client key.'
        }

        Invoke-DesktopButton -Id OpenProvisioning
        if ($UnusableClientPackage) {
            Find-DesktopElement -Id StagedPackageStatus -Text 'A package is staged.' | Out-Null
        }
        else {
            Find-DesktopElement -Id StagedPackageStatus -Text 'Staging is empty.' | Out-Null
        }
        Write-Host 'WPF first-run checkpoint: choosing and previewing the valid signed package.'
        Select-ProvisioningZip -Package $SyntheticProvisioningPackage
        $preview = Find-DesktopElement -Id ProvisioningPreview -Text 'Signature verified'
        if ($UnusableClientPackage) {
            Find-DesktopElement -Id StagedPackageStatus -Text 'A different package is staged.' | Out-Null
        }
        else {
            Find-DesktopElement -Id StagedPackageStatus -Text 'Staging is empty.' | Out-Null
        }
        Save-WpfCheckpoint -Checkpoint '04-signed-preview' -Element $preview
        Invoke-DesktopButton -Id StageProvisioningPackage
        Find-DesktopElement -Id ProvisioningFeedback -Text 'Package staged.' | Out-Null
        Find-DesktopElement -Id StagedPackageStatus -Text 'The selected package is staged.' | Out-Null
        Write-Host 'WPF first-run checkpoint: valid package staged; exercising discard and restage.'
        Invoke-DesktopButton -Id DiscardProvisioningPackage
        Find-DesktopElement -Id ProvisioningFeedback -Text 'was discarded' | Out-Null
        Find-DesktopElement -Id StagedPackageStatus -Text 'Staging is empty.' | Out-Null
        Invoke-DesktopButton -Id StageProvisioningPackage
        Find-DesktopElement -Id ProvisioningFeedback -Text 'Package staged.' | Out-Null
        Invoke-DesktopButton -Id CloseProvisioning

        Invoke-DesktopButton -Id StartService
        Find-DesktopElement -Id MaintenanceStatus -Text 'local status responded.' -TimeoutSeconds 40 | Out-Null
        $sha = (Get-FileHash -LiteralPath $SyntheticProvisioningPackage -Algorithm SHA256).Hash.ToLowerInvariant()
        $effectiveBinding = Find-DesktopElement -Id EffectiveBinding -Text $sha
        Write-Host 'WPF first-run checkpoint: the service reported the exact effective package fingerprint.'
        if (Test-Path -LiteralPath (Join-Path $env:ProgramData 'DeviceConnectEdge\provisioning\pending.zip')) {
            throw 'The pending package survived its verified durable activation.'
        }
        Save-WpfCheckpoint -Checkpoint '05-effective-binding' -Element $effectiveBinding
        Invoke-ConfirmedMaintenance -Action Stop
        Find-DesktopElement -Id MaintenanceStatus -Text 'Windows confirmed that the service stopped.' -TimeoutSeconds 40 | Out-Null
        $process.CloseMainWindow() | Out-Null
        if (-not $process.WaitForExit(10000)) { throw 'The native desktop did not close before the stopped-state test.' }
        $process.Dispose()
        $process = $null
        $process = Start-Process -FilePath $exe -PassThru
        Find-DesktopElement -Id ScmStatus -Text 'Windows service stopped' | Out-Null
        Invoke-DesktopButton -Id OpenProvisioning
        Find-DesktopElement -Id ProvisioningReadiness -Text 'A signed assignment is already effective.' | Out-Null
        if ((Find-DesktopElement -Id ChooseProvisioningPackage).Current.IsEnabled) {
            throw 'A fresh desktop offered to stage an assignment over a durable binding while Edge was stopped.'
        }
        Invoke-DesktopButton -Id CloseProvisioning
        Invoke-DesktopButton -Id StartService
        Find-DesktopElement -Id EffectiveBinding -Text $sha | Out-Null
        Write-Host 'Graphical preflight, staging, discard, restaging, exact activation, and stopped-state binding protection passed.'
    }

    $process.CloseMainWindow() | Out-Null
    if (-not $process.WaitForExit(10000)) { throw 'The native desktop did not close normally.' }
    if ((Get-Service -Name DeviceConnectEdge).Status -ne 'Running') {
        throw 'The acquisition service stopped when the desktop closed.'
    }
    Write-Host 'The native desktop displayed authenticated status, exposed keyboard refresh, and closed without stopping Edge.'
}
finally {
    if ($null -ne $process) {
        try {
            if (-not $process.HasExited) {
                $process.CloseMainWindow() | Out-Null
                if (-not $process.WaitForExit(5000)) {
                    Stop-Process -InputObject $process -Force -ErrorAction SilentlyContinue
                    $process.WaitForExit(5000) | Out-Null
                }
            }
        }
        finally { $process.Dispose() }
    }
}
