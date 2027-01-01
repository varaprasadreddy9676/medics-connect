[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Setup,
    [Parameter(Mandatory)]
    [switch]$DisposableWindowsHost,
    [switch]$Interactive,
    [ValidatePattern('^[a-fA-F0-9]{40}$')]
    [string]$ExpectedSignerThumbprint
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
$setupPath = (Resolve-Path -LiteralPath $Setup).Path
$signature = Get-AuthenticodeSignature -LiteralPath $setupPath
if ($ExpectedSignerThumbprint -and ($signature.Status -ne 'Valid' -or
    $signature.SignerCertificate.Thumbprint -ne $ExpectedSignerThumbprint)) {
    throw 'The installer signature did not match the authorized trusted signer.'
}
if (-not $ExpectedSignerThumbprint) {
    Write-Host 'Testing a development artifact. This run does not validate trusted Authenticode.'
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
    param([string]$Operation)
    $arguments = @('/norestart')
    if (-not $Interactive) {
        $arguments += '/quiet'
        if ($Operation) { $arguments += $Operation }
    }
    $result = Start-Process -FilePath $setupPath -ArgumentList $arguments -PassThru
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
}

Invoke-Setup
Confirm-BootstrapInstalled
$marker = Join-Path $RuntimeData 'synthetic-retention-probe.txt'
[IO.File]::WriteAllText($marker, 'Device Connect synthetic installer retention probe')
try {
    Invoke-Setup '/repair'
    Confirm-BootstrapInstalled
    if (-not (Test-Path -LiteralPath $marker -PathType Leaf)) { throw 'Repair did not preserve the data path.' }

    Invoke-Setup '/uninstall'
    if ((Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath (Join-Path $install 'Desktop\DeviceConnect.Desktop.exe')) -or
        -not (Test-Path -LiteralPath $marker -PathType Leaf)) {
        throw 'Uninstall did not remove installed code and preserve synthetic storage.'
    }

    Invoke-Setup
    Confirm-BootstrapInstalled
    if (-not (Test-Path -LiteralPath $marker -PathType Leaf)) { throw 'Reinstall did not retain prior storage.' }
    $mode = if ($Interactive) { 'graphical' } else { 'unattended' }
    Write-Host "Windows Burn $mode install, repair, uninstall, reinstall and storage retention passed."
}
finally {
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) { Invoke-Setup '/uninstall' }
}
