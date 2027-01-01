[CmdletBinding()]
param(
    [string]$DesktopPath = (Join-Path $env:ProgramFiles 'Device Connect\Desktop\DeviceConnect.Desktop.exe')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or -not [Environment]::UserInteractive -or (Get-Process -Id $PID).SessionId -eq 0) {
    throw 'Use an interactive Windows x64 session with access to the Device Connect local status reader role.'
}

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$automation = [System.Windows.Automation.AutomationElement]
$scope = [System.Windows.Automation.TreeScope]
$exe = (Resolve-Path -LiteralPath $DesktopPath).Path
$process = Start-Process -FilePath $exe -PassThru
try {
    $root = $automation::RootElement
    $ownsWindow = [System.Windows.Automation.PropertyCondition]::new($automation::ProcessIdProperty, $process.Id)
    $latestStatus = [System.Windows.Automation.PropertyCondition]::new($automation::AutomationIdProperty, 'ScmStatus')
    $refresh = [System.Windows.Automation.PropertyCondition]::new($automation::AutomationIdProperty, 'RefreshStatus')
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $window = $null
    $status = $null
    do {
        $window = $root.FindFirst($scope::Children, $ownsWindow)
        if ($null -ne $window) { $status = $window.FindFirst($scope::Descendants, $latestStatus) }
        if ($status -and $status.Current.Name -eq 'Local service reachable') { break }
        if ($process.HasExited) { throw 'The desktop closed before showing a verified local status.' }
        Start-Sleep -Milliseconds 200
    } while ($watch.Elapsed.TotalSeconds -lt 20)

    if ($null -eq $status -or $status.Current.Name -ne 'Local service reachable') {
        throw 'The desktop did not display authenticated live service status in time.'
    }

    $button = $window.FindFirst($scope::Descendants, $refresh)
    if ($null -eq $button -or -not $button.Current.IsKeyboardFocusable) {
        throw 'The native refresh control was not accessible by keyboard.'
    }
    $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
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
