[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
Assert-ElevatedWindows
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName
    Wait-DeviceConnectServiceState Stopped
    Invoke-ServiceConfiguration @('delete', $ServiceName)
}
if (Test-Path -LiteralPath $BinaryRoot -PathType Container) {
    Assert-OrdinaryItem $BinaryRoot
    $administratorSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $binaryAcl = Get-Acl -LiteralPath $BinaryRoot
    if (-not $binaryAcl.AreAccessRulesProtected -or
        -not $administratorSid.Equals($binaryAcl.GetOwner([System.Security.Principal.SecurityIdentifier]))) {
        throw 'The previous binary directory ownership or security is unexpected.'
    }
    foreach ($entry in Get-ChildItem -LiteralPath $BinaryRoot -Force -Recurse) {
        Assert-OrdinaryItem $entry.FullName
    }
    Remove-Item -LiteralPath $BinaryRoot -Recurse
}
Write-Host 'Device Connect Edge is unregistered. Encrypted journals, signed configuration and Windows event records are retained.'
