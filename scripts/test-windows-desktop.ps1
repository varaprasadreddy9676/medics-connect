[CmdletBinding()]
param(
    [string]$DesktopPath = (Join-Path $env:ProgramFiles 'Device Connect\Desktop\DeviceConnect.Desktop.exe'),
    [switch]$Lifecycle,
    [switch]$DisposableWindowsHost,
    [switch]$RequireDelegatedRole
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or -not [Environment]::UserInteractive -or (Get-Process -Id $PID).SessionId -eq 0) {
    throw 'Use an interactive Windows x64 session with access to the Device Connect local status reader role.'
}
if ($Lifecycle -and -not $DisposableWindowsHost) {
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

function Confirm-MaintenanceDialog {
    $ownsWindow = [System.Windows.Automation.PropertyCondition]::new($automation::ProcessIdProperty, $process.Id)
    $yes = [System.Windows.Automation.PropertyCondition]::new($automation::NameProperty, 'Yes')
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        foreach ($window in $root.FindAll($scope::Children, $ownsWindow)) {
            $button = $window.FindFirst($scope::Descendants, $yes)
            if ($button -and $button.Current.IsEnabled -and
                $button.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button) {
                $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
                return
            }
        }
        Start-Sleep -Milliseconds 200
    } while ($watch.Elapsed.TotalSeconds -lt 10)
    throw 'The native maintenance confirmation was not available.'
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

try {
    Find-DesktopElement -Id ScmStatus -Text 'Local service reachable' | Out-Null
    Invoke-DesktopButton -Id RefreshStatus

    if ($Lifecycle) {
        Find-DesktopElement -Id AssignmentStatus -Text 'Assignment needed' | Out-Null
        Invoke-DesktopButton -Id StopService
        Confirm-MaintenanceDialog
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
        Invoke-DesktopButton -Id RestartService
        Confirm-MaintenanceDialog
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
        $process = Start-Process -FilePath $exe -PassThru
        Find-DesktopElement -Id MaintenanceStatus -Text 'local status responded.' | Out-Null
        Write-Host 'The native desktop verified actual Windows start, stop, and restart, including receipt recovery after closing.'
    }

    $process.CloseMainWindow() | Out-Null
    if (-not $process.WaitForExit(10000)) { throw 'The native desktop did not close normally.' }
    if ((Get-Service -Name DeviceConnectEdge).Status -ne 'Running') {
        throw 'The acquisition service stopped when the desktop closed.'
    }
    Write-Host 'The native desktop displayed authenticated status, exposed keyboard refresh, and closed without stopping Edge.'
}
finally {
    if (-not $process.HasExited) { $process.CloseMainWindow() | Out-Null }
    $process.Dispose()
}
