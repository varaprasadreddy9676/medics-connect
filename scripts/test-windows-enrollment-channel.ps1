#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$ProbeDll,
    [string]$ApprovedGrantFile
)

. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
Assert-ElevatedWindows
Wait-DeviceConnectServiceState Running
$service = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
$image = if ($service.PathName -match '^"([^"]+)"$') { $Matches[1] } else { $service.PathName }
$executable = Get-Item -LiteralPath $image
Assert-OrdinaryItem $executable.FullName
if ($executable.Name -ine 'DeviceConnect.Edge.WindowsService.exe') {
    throw 'The installed service does not use the expected executable.'
}

$status = & $executable.FullName --enrollment-status
if ($LASTEXITCODE -ne 0) { throw 'The elevated enrollment status request did not complete.' }
$initial = $status | ConvertFrom-Json
if ($initial.stage -notin @('NotConfigured', 'Ready', 'RetrySameGrant', 'Held', 'CertificateReady')) {
    throw 'The service returned an unknown enrollment stage.'
}

$probe = (Resolve-Path -LiteralPath $ProbeDll).Path
& dotnet $probe verify-enrollment-denied
if ($LASTEXITCODE -ne 0) { throw 'The restricted token was not positively denied enrollment access.' }

$invalid = '{}' | & $executable.FullName --redeem-enrollment
if ($LASTEXITCODE -ne 1 -or ($invalid | ConvertFrom-Json).reason -ne 'ENROLLMENT_GRANT_INVALID') {
    throw 'Malformed grant input did not receive the expected refusal.'
}

if ($ApprovedGrantFile) {
    $grantFile = Get-Item -LiteralPath $ApprovedGrantFile
    Assert-OrdinaryItem $grantFile.FullName
    if ($grantFile -isnot [IO.FileInfo] -or $grantFile.Length -lt 1 -or $grantFile.Length -gt 4096) {
        throw 'Provide a bounded one-use grant from the approved provisioning channel.'
    }
    $first = Get-Content -LiteralPath $grantFile.FullName -Raw | & $executable.FullName --redeem-enrollment
    if ($LASTEXITCODE -ne 0) { throw 'Enrollment did not finish. Check status and retain the exact authorized grant for an eligible retry.' }
    $second = Get-Content -LiteralPath $grantFile.FullName -Raw | & $executable.FullName --redeem-enrollment
    if ($LASTEXITCODE -ne 0) { throw 'The same grant could not be reconciled.' }
    $result = $first | ConvertFrom-Json
    if ($result.stage -ne 'CertificateReady' -or $result.certificateSha256 -cnotmatch '^[a-f0-9]{64}$' -or
        $first -cne $second) {
        throw 'The service did not preserve the exact ready certificate on grant replay.'
    }
}

Write-Host 'Windows enrollment channel authorization and input boundaries verified.'
