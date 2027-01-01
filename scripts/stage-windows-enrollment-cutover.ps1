#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$SignedReplacementPackage
)

. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
Assert-ElevatedWindows
Wait-DeviceConnectServiceState Stopped
$effective = Join-Path $RuntimeData 'effective-assignment.zip'
$directory = Join-Path $DataRoot 'provisioning'
$pending = Join-Path $directory 'pending-enrollment-cutover.zip'
$lockPath = Join-Path $DataRoot 'control/provisioning.lck'
foreach ($path in @($DataRoot, $RuntimeData, $directory, $effective, $lockPath)) {
    Assert-OrdinaryItem $path
}

$candidate = Get-Item -LiteralPath $SignedReplacementPackage
Assert-OrdinaryItem $candidate.FullName
if ($candidate -isnot [IO.FileInfo] -or $candidate.Extension -ine '.zip' -or
    $candidate.Length -lt 1 -or $candidate.Length -gt 114688) {
    throw 'Provide the approved signed replacement ZIP within the maximum package size.'
}

$coordination = [IO.File]::Open($lockPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
try {
    $digest = (Get-FileHash -LiteralPath $candidate.FullName -Algorithm SHA256).Hash
    if (Test-Path -LiteralPath $pending) {
        Assert-OrdinaryItem $pending
        if ((Get-FileHash -LiteralPath $pending -Algorithm SHA256).Hash -cne $digest) {
            throw 'A different renewal cutover is already staged. Reconcile the existing candidate before replacing it.'
        }
    } else {
        $temp = "$pending.$([guid]::NewGuid().ToString('N')).tmp"
        try {
            $inputStream = [IO.File]::Open($candidate.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            try {
                $outputStream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                try {
                    if ($inputStream.Length -lt 1 -or $inputStream.Length -gt 114688) {
                        throw 'The signed replacement ZIP changed size before staging.'
                    }
                    $inputStream.CopyTo($outputStream)
                    $outputStream.Flush($true)
                } finally { $outputStream.Dispose() }
            } finally { $inputStream.Dispose() }
            if ((Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash -cne $digest) {
                throw 'The approved replacement ZIP changed during staging.'
            }
            [IO.File]::Move($temp, $pending, $false)
        } finally {
            if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp }
        }
    }
    Write-Host "Signed renewal candidate staged. SHA-256 $($digest.ToLowerInvariant())."
} finally { $coordination.Dispose() }
