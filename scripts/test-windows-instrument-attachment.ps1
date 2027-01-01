#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [switch]$AuthorizedBench,
    [Parameter(Mandatory)]
    [ValidatePattern('^COM[1-9][0-9]{0,3}$')]
    [string]$InitialPort,
    [Parameter(Mandatory)]
    [ValidatePattern('^COM[1-9][0-9]{0,3}$')]
    [string]$ExpectedReturnPort,
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9A-Fa-f]{4}$')]
    [string]$UsbVendorId,
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9A-Fa-f]{4}$')]
    [string]$UsbProductId,
    [Parameter(Mandatory)]
    [ValidatePattern('^\d+(\.\d+){1,3}$')]
    [string]$ExpectedDriverVersion,
    [Parameter(Mandatory)]
    [string]$EvidenceFile,
    [switch]$CheckSamePortReplacement
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or -not $AuthorizedBench -or -not [Environment]::UserInteractive) {
    throw 'Run in an interactive Windows session on the authorized instrument test bench.'
}
$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EvidenceFile)
if ([IO.Path]::GetExtension($destination) -ine '.json' -or
    -not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($destination))) {
    throw 'Choose a new .json file in an existing evidence directory.'
}

function Find-Port {
    param([Parameter(Mandatory)][string]$Port)
    $suffix = '\(' + [regex]::Escape($Port) + '\)$'
    $devices = @(Get-PnpDevice -PresentOnly |
        Where-Object { $_.Class -eq 'Ports' -and $_.FriendlyName -match $suffix })
    if ($devices.Count -gt 1) {
        throw 'Windows reported multiple present devices for the selected COM port.'
    }
    if ($devices.Count -eq 1) { $devices[0] }
}

function Get-Attachment {
    param([Parameter(Mandatory)][string]$Port)
    $device = Find-Port $Port
    if ($null -eq $device -or [string]::IsNullOrWhiteSpace($device.InstanceId)) {
        throw 'A uniquely identifiable present device was not reported for the selected COM port.'
    }

    $hardware = Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName DEVPKEY_Device_HardwareIds
    $driver = Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName DEVPKEY_Device_DriverVersion
    $pair = '(?:^|[\\+&])VID_' + $UsbVendorId + '[+&]PID_' + $UsbProductId + '(?:$|[\\+&])'
    $hardwareMatch = @($hardware.Data | Where-Object { $_ -match $pair }).Count -gt 0
    $driverVersion = [string]$driver.Data
    [pscustomobject]@{
        Port = $Port.ToUpperInvariant()
        InstanceId = $device.InstanceId
        StatusOk = $device.Status -eq 'OK'
        UsbFamilyMatches = $hardwareMatch
        ReportedDriverVersion = if ($driverVersion -match '^\d+(\.\d+){1,3}$') { $driverVersion } else { $null }
        DriverVersionMatches = $driverVersion -eq $ExpectedDriverVersion
    }
}

function Add-AttachmentObservation {
    param([Parameter(Mandatory)][string]$Stage, [Parameter(Mandatory)]$Attachment)
    $observations.Add([ordered]@{
        stage = $Stage
        observedAtUtc = [DateTime]::UtcNow.ToString('O')
        port = $Attachment.Port
        windowsStatusOk = $Attachment.StatusOk
        usbFamilyMatches = $Attachment.UsbFamilyMatches
        driverVersion = $Attachment.ReportedDriverVersion
        driverVersionMatches = $Attachment.DriverVersionMatches
    })
}

$observations = [System.Collections.Generic.List[object]]::new()
$report = [ordered]@{
    schemaVersion = '1.0'
    check = 'windows-usb-serial-attachment'
    osVersion = [Environment]::OSVersion.Version.ToString()
    osArchitecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    startedAtUtc = [DateTime]::UtcNow.ToString('O')
    initialPort = $InitialPort.ToUpperInvariant()
    expectedReturnPort = $ExpectedReturnPort.ToUpperInvariant()
    expectedUsbVendorId = $UsbVendorId.ToUpperInvariant()
    expectedUsbProductId = $UsbProductId.ToUpperInvariant()
    expectedDriverVersion = $ExpectedDriverVersion
    observations = $observations
    sameWindowsInstance = $null
    samePortReplacementRequested = [bool]$CheckSamePortReplacement
    samePortReplacementDistinguished = $null
    sameWindowsInstanceAfterReplacement = $null
    failureCode = $null
    result = 'INCOMPLETE'
    lastStage = 'BASELINE'
}

# Reserve a fresh report before the operator handles the bench equipment.
$output = [IO.File]::Open($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try {
    $before = Get-Attachment $InitialPort
    Add-AttachmentObservation 'BASELINE' $before
    if (-not ($before.StatusOk -and $before.UsbFamilyMatches -and $before.DriverVersionMatches)) {
        $report.result = 'MISMATCH'
        $report.failureCode = 'BASELINE_MISMATCH'
        throw 'Baseline Windows status, USB family or driver version differs from the approved setup.'
    }

    $report.lastStage = 'DISCONNECT'
    Read-Host 'Disconnect the approved USB serial adapter from this bench and press Enter' | Out-Null
    $absent = $null -eq (Find-Port $InitialPort)
    $observations.Add([ordered]@{
        stage = 'DISCONNECT'
        observedAtUtc = [DateTime]::UtcNow.ToString('O')
        port = $InitialPort.ToUpperInvariant()
        portAbsent = $absent
    })
    if (-not $absent) {
        $report.result = 'MISMATCH'
        $report.failureCode = 'INITIAL_PORT_STILL_PRESENT'
        throw 'Windows still reports a present device on the initial port.'
    }

    $report.lastStage = 'REATTACH'
    Read-Host 'Reconnect the same adapter to the approved USB socket and press Enter when Windows finishes enumeration' | Out-Null
    $after = Get-Attachment $ExpectedReturnPort
    Add-AttachmentObservation 'REATTACH' $after
    $report.sameWindowsInstance = $before.InstanceId -ieq $after.InstanceId
    if (-not ($after.StatusOk -and $after.UsbFamilyMatches -and $after.DriverVersionMatches)) {
        $report.result = 'MISMATCH'
        $report.failureCode = 'RETURN_PORT_MISMATCH'
        throw 'After reattachment, Windows status, USB family or driver differs from the approved setup.'
    }

    if (-not $report.sameWindowsInstance) {
        $report.result = 'REVIEW_REQUIRED'
        $report.failureCode = 'RETURNED_INSTANCE_CHANGED'
        throw 'The returning Windows instance differs from the original.'
    }

    if ($CheckSamePortReplacement) {
        $report.lastStage = 'REPLACEMENT_DISCONNECT'
        Read-Host 'Disconnect the approved adapter again and press Enter when the port disappears' | Out-Null
        $replacementPortAbsent = $null -eq (Find-Port $ExpectedReturnPort)
        $observations.Add([ordered]@{
            stage = 'REPLACEMENT_DISCONNECT'
            observedAtUtc = [DateTime]::UtcNow.ToString('O')
            port = $ExpectedReturnPort.ToUpperInvariant()
            portAbsent = $replacementPortAbsent
        })
        if (-not $replacementPortAbsent) {
            $report.result = 'MISMATCH'
            $report.failureCode = 'REPLACEMENT_PORT_STILL_PRESENT'
            throw 'Windows still reports a present instance after the original adapter was disconnected.'
        }

        $report.lastStage = 'REPLACEMENT'
        Read-Host 'Connect the alternate bench adapter and map it to the same COM port, then press Enter' | Out-Null
        $alternate = Get-Attachment $ExpectedReturnPort
        Add-AttachmentObservation 'REPLACEMENT' $alternate
        $report.samePortReplacementDistinguished = $before.InstanceId -ine $alternate.InstanceId
        if (-not ($alternate.StatusOk -and $alternate.UsbFamilyMatches -and $alternate.DriverVersionMatches) -or
            -not $report.samePortReplacementDistinguished) {
            $report.result = 'REVIEW_REQUIRED'
            $report.failureCode = 'REPLACEMENT_NOT_DISTINGUISHED'
            throw 'Windows did not distinguish the approved adapter from the expected same-family, same-driver replacement.'
        }

        $report.lastStage = 'ORIGINAL_RESTORED'
        Read-Host 'Disconnect the alternate and reconnect the original adapter on the approved port, then press Enter' | Out-Null
        $restored = Get-Attachment $ExpectedReturnPort
        Add-AttachmentObservation 'ORIGINAL_RESTORED' $restored
        $report.sameWindowsInstanceAfterReplacement = $before.InstanceId -ieq $restored.InstanceId
        if (-not ($restored.StatusOk -and $restored.UsbFamilyMatches -and $restored.DriverVersionMatches) -or
            -not $report.sameWindowsInstanceAfterReplacement) {
            $report.result = 'REVIEW_REQUIRED'
            $report.failureCode = 'ORIGINAL_INSTANCE_NOT_RESTORED'
            throw 'Windows did not confirm the original approved adapter after the replacement check.'
        }
    }

    $report.result = 'OBSERVED'
} catch {
    if (-not $report.failureCode) { $report.failureCode = 'WINDOWS_OBSERVATION_NOT_AVAILABLE' }
    throw "Instrument attachment could not be confirmed at stage $($report.lastStage). Review the bench evidence."
} finally {
    $report.completedAtUtc = [DateTime]::UtcNow.ToString('O')
    try {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($report | ConvertTo-Json -Depth 5) + "`n")
        $output.Write($bytes, 0, $bytes.Length)
        $output.Flush($true)
    } finally {
        $output.Dispose()
    }
}

Write-Host 'Windows attachment observations recorded. Verify the physical instrument, Device Connect hold behavior and HIS receipt separately.'
