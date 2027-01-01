[CmdletBinding()]
param(
    [string]$DesktopPath = (Join-Path $env:ProgramFiles 'Device Connect\Desktop\DeviceConnect.Desktop.exe'),
    [switch]$Lifecycle,
    [switch]$DisposableWindowsHost,
    [switch]$RequireDelegatedRole,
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
if (-not ('DeviceConnect.DesktopTest.MaintenanceDialog' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace DeviceConnect.DesktopTest
{
    public static class MaintenanceDialog
    {
        private delegate bool WindowCallback(IntPtr window, IntPtr state);

        [DllImport("user32.dll")]
        private static extern bool EnumWindows(WindowCallback callback, IntPtr state);

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetClassName(IntPtr window, StringBuilder value, int length);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetWindowText(IntPtr window, StringBuilder value, int length);

        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr window);

        [DllImport("user32.dll")]
        private static extern bool IsWindowEnabled(IntPtr window);

        [DllImport("user32.dll")]
        private static extern IntPtr GetDlgItem(IntPtr window, int id);

        public static IntPtr FindVisibleDialog(uint expectedPid, string expectedTitle)
        {
            IntPtr dialog = IntPtr.Zero;
            EnumWindows((window, state) =>
            {
                uint pid;
                GetWindowThreadProcessId(window, out pid);
                if (pid != expectedPid || !IsWindowVisible(window))
                    return true;

                var value = new StringBuilder(128);
                if (GetClassName(window, value, value.Capacity) == 0 || value.ToString() != "#32770")
                    return true;
                value.Clear();
                if (GetWindowText(window, value, value.Capacity) == 0 ||
                    !String.Equals(value.ToString(), expectedTitle, StringComparison.Ordinal))
                    return true;

                dialog = window;
                return false;
            }, IntPtr.Zero);
            return dialog;
        }

        public static IntPtr FindYesButton(IntPtr dialog)
        {
            const int idYes = 6;
            var button = GetDlgItem(dialog, idYes);
            return button != IntPtr.Zero && IsWindowVisible(button) && IsWindowEnabled(button)
                ? button : IntPtr.Zero;
        }
    }
}
'@
}
$automation = [System.Windows.Automation.AutomationElement]
$scope = [System.Windows.Automation.TreeScope]
$root = $automation::RootElement
$exe = (Resolve-Path -LiteralPath $DesktopPath).Path
$process = Start-Process -FilePath $exe -PassThru

function Find-DesktopElement {
    param([string]$Id, [string]$Text, [int]$TimeoutSeconds = 20)

    $processMatch = [System.Windows.Automation.PropertyCondition]::new($automation::ProcessIdProperty, $process.Id)
    $idMatch = [System.Windows.Automation.PropertyCondition]::new($automation::AutomationIdProperty, $Id)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ($process.HasExited) { throw 'The desktop closed before yielding the expected observation.' }
        foreach ($window in $root.FindAll($scope::Children, $processMatch)) {
            $candidate = $window.FindFirst($scope::Descendants, $idMatch)
            if ($candidate -and (-not $Text -or $candidate.Current.Name.Contains($Text))) { return $candidate }
        }
        Start-Sleep -Milliseconds 200
    } while ($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    throw "The desktop did not yield the expected $Id state."
}

function Invoke-DesktopButton {
    param([string]$Id)

    $button = Find-DesktopElement -Id $Id
    if (-not $button.Current.IsKeyboardFocusable -or -not $button.Current.IsEnabled) {
        throw "The $Id button was not keyboard-operable."
    }
    if ($button.Current.IsOffscreen) { $button.SetFocus() }
    $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
}

function Invoke-ConfirmedMaintenance {
    param([Parameter(Mandatory)][ValidateSet('Stop', 'Restart')][string]$Action)

    Write-Host "WPF maintenance checkpoint: requesting $Action."
    Invoke-DesktopButton -Id "${Action}Service"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $lastObservation = 'owned native dialog not visible'
    do {
        if ($process.HasExited) { throw "Desktop exited while waiting for the $Action confirmation." }
        $dialog = [DeviceConnect.DesktopTest.MaintenanceDialog]::FindVisibleDialog(
            [uint32]$process.Id, "$Action Device Connect Edge")
        if ($dialog -ne [IntPtr]::Zero) {
            $lastObservation = 'owned native dialog visible without an enabled Yes control'
            $buttonHandle = [DeviceConnect.DesktopTest.MaintenanceDialog]::FindYesButton($dialog)
            if ($buttonHandle -ne [IntPtr]::Zero) {
                $lastObservation = 'native Yes control visible without an accessible Invoke pattern'
                try {
                    $button = $automation::FromHandle($buttonHandle)
                    $pattern = $null
                    if ($button -and $button.Current.ProcessId -eq $process.Id -and
                        $button.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button -and
                        $button.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) {
                        $pattern.Invoke()
                        Write-Host "WPF maintenance checkpoint: invoked the real native Yes button for $Action."
                        return
                    }
                }
                catch [System.Windows.Automation.ElementNotAvailableException] {
                    $lastObservation = 'native Yes control changed during UI Automation discovery'
                }
            }
        }
        Start-Sleep -Milliseconds 200
    } while ($watch.Elapsed.TotalSeconds -lt 15)
    $service = Get-Service -Name DeviceConnectEdge -ErrorAction SilentlyContinue
    $serviceState = if ($service) { $service.Status } else { 'Missing' }
    throw "Native ${Action} confirmation failed. Last observation: ${lastObservation}. Windows service: ${serviceState}."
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
    param([string]$Package)

    Invoke-DesktopButton -Id ChooseProvisioningPackage
    $path = (Resolve-Path -LiteralPath $Package).Path
    $ownsWindow = [System.Windows.Automation.PropertyCondition]::new($automation::ProcessIdProperty, $process.Id)
    $edit = [System.Windows.Automation.PropertyCondition]::new($automation::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Edit)
    $open = [System.Windows.Automation.PropertyCondition]::new($automation::NameProperty, 'Open')
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        foreach ($window in $root.FindAll($scope::Children, $ownsWindow)) {
            if ($window.Current.Name -ne 'Open') { continue }
            $fileField = $window.FindFirst($scope::Descendants, $edit)
            $openButton = $window.FindFirst($scope::Descendants, $open)
            if ($fileField -and $openButton) {
                $fileField.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($path)
                $openButton.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
                return
            }
        }
        Start-Sleep -Milliseconds 200
    } while ($watch.Elapsed.TotalSeconds -lt 10)
    throw 'The graphical package chooser did not expose its file and open controls.'
}

try {
    Find-DesktopElement -Id ScmStatus -Text 'Local service reachable' | Out-Null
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
        Invoke-ConfirmedMaintenance -Action Stop
        Find-DesktopElement -Id MaintenanceStatus -Text 'Windows confirmed that the service stopped.' -TimeoutSeconds 40 | Out-Null

        if ($UnusableClientPackage) {
            Write-Host 'WPF first-run checkpoint: opening the signed fixture that has no usable client key.'
            Invoke-DesktopButton -Id OpenProvisioning
            Select-ProvisioningZip -Package $UnusableClientPackage
            Find-DesktopElement -Id ProvisioningPreview -Text 'Signature verified' | Out-Null
            Invoke-DesktopButton -Id StageProvisioningPackage
            Find-DesktopElement -Id ProvisioningFeedback -Text 'Package staged.' | Out-Null
            Invoke-DesktopButton -Id CloseProvisioning
            Invoke-DesktopButton -Id StartService
            Find-DesktopElement -Id AssignmentStatus -Text 'Assignment refused' -TimeoutSeconds 40 | Out-Null
            if (Test-Path -LiteralPath (Join-Path $env:ProgramData 'DeviceConnectEdge\data\effective-assignment.zip')) {
                throw 'A signed assignment with no usable client key became durable.'
            }
            Invoke-ConfirmedMaintenance -Action Stop
            Find-DesktopElement -Id MaintenanceStatus -Text 'Windows confirmed that the service stopped.' -TimeoutSeconds 40 | Out-Null
            Write-Host 'The service refused a validly signed package with no usable client key.'
        }

        Invoke-DesktopButton -Id OpenProvisioning
        Write-Host 'WPF first-run checkpoint: choosing and previewing the valid signed package.'
        Select-ProvisioningZip -Package $SyntheticProvisioningPackage
        Find-DesktopElement -Id ProvisioningPreview -Text 'Signature verified' | Out-Null
        Invoke-DesktopButton -Id StageProvisioningPackage
        Find-DesktopElement -Id ProvisioningFeedback -Text 'Package staged.' | Out-Null
        Write-Host 'WPF first-run checkpoint: valid package staged; exercising discard and restage.'
        Invoke-DesktopButton -Id DiscardProvisioningPackage
        Find-DesktopElement -Id ProvisioningFeedback -Text 'was discarded' | Out-Null
        Invoke-DesktopButton -Id StageProvisioningPackage
        Find-DesktopElement -Id ProvisioningFeedback -Text 'Package staged.' | Out-Null
        Invoke-DesktopButton -Id CloseProvisioning

        Invoke-DesktopButton -Id StartService
        Find-DesktopElement -Id MaintenanceStatus -Text 'local status responded.' -TimeoutSeconds 40 | Out-Null
        $sha = (Get-FileHash -LiteralPath $SyntheticProvisioningPackage -Algorithm SHA256).Hash.ToLowerInvariant()
        Find-DesktopElement -Id EffectiveBinding -Text $sha | Out-Null
        Write-Host 'WPF first-run checkpoint: the service reported the exact effective package fingerprint.'
        if (Test-Path -LiteralPath (Join-Path $env:ProgramData 'DeviceConnectEdge\provisioning\pending.zip')) {
            throw 'The pending package survived its verified durable activation.'
        }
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
