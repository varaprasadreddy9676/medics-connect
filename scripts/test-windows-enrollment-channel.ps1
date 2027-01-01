#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$ProbeDll,
    [string]$ApprovedGrantFile,
    [string]$ApprovedTrustBundle,
    [ValidatePattern('^[a-f0-9]{64}$')]
    [string]$ExpectedActivatedCertificateSha256,
    [DateTimeOffset]$CloudReceiptAfterUtc,
    [switch]$ExpectIngressTlsRefusal,
    [ValidateRange(1, 2147483647)]
    [int]$ExpectedPendingCaptureCount
)

. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
Assert-ElevatedWindows
if ($PSBoundParameters.ContainsKey('ExpectedPendingCaptureCount') -and -not $ExpectIngressTlsRefusal) {
    throw 'Use the pending capture count check only for the isolated ingress refusal rehearsal.'
}
Wait-DeviceConnectServiceState Running
$service = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
$image = if ($service.PathName -match '^"([^"]+)"$') { $Matches[1] } else { $service.PathName }
$executable = Get-Item -LiteralPath $image
Assert-OrdinaryItem $executable.FullName
if ($executable.Name -ine 'DeviceConnect.Edge.WindowsService.exe') {
    throw 'The installed service does not use the expected executable.'
}

if ($ApprovedTrustBundle) {
    $bundle = (Resolve-Path -LiteralPath $ApprovedTrustBundle).Path
    & $executable.FullName --install-enrollment-trust $bundle
    if ($LASTEXITCODE -ne 0) { throw 'The approved enrollment trust bundle was refused.' }
    & $executable.FullName --install-enrollment-trust $bundle
    if ($LASTEXITCODE -ne 0) { throw 'The identical enrollment trust bundle was not safely reusable.' }
}

$status = & $executable.FullName --enrollment-status
if ($LASTEXITCODE -ne 0) { throw 'The elevated enrollment status request did not complete.' }
$initial = $status | ConvertFrom-Json
if ($initial.stage -notin @('NotConfigured', 'Ready', 'RetrySameGrant', 'Held', 'CertificateReady')) {
    throw 'The service returned an unknown enrollment stage.'
}

if ($ApprovedTrustBundle -and $initial.stage -eq 'NotConfigured') {
    throw 'The Windows service did not observe the installed enrollment trust.'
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

if ($ExpectIngressTlsRefusal -and $PSBoundParameters.ContainsKey('CloudReceiptAfterUtc')) {
    throw 'Use separate runs for expected cloud acceptance and expected TLS refusal.'
}
if ($PSBoundParameters.ContainsKey('CloudReceiptAfterUtc') -and -not $ExpectedActivatedCertificateSha256) {
    throw 'Provide the expected activated certificate when checking a fresh cloud receipt.'
}
if ($ExpectedActivatedCertificateSha256) {
    $certificate = & $executable.FullName --enrollment-status
    if ($LASTEXITCODE -ne 0) { throw 'The activated enrollment status request failed.' }
    $credential = $certificate | ConvertFrom-Json
    if ($credential.stage -ne 'CertificateReady' -or $credential.certificateSha256 -cne $ExpectedActivatedCertificateSha256) {
        throw 'The service did not report the expected approved gateway certificate.'
    }

    $snapshot = & dotnet $probe snapshot
    if ($LASTEXITCODE -ne 0) { throw 'The active assignment status request failed.' }
    $active = $snapshot | ConvertFrom-Json -AsHashtable
    if ($active.configurationState -ne 'BOUND' -or
        $active.effectiveEnrolledCertificateSha256 -cne $ExpectedActivatedCertificateSha256) {
        throw 'The Windows worker has not activated a signed assignment with the expected enrolled certificate.'
    }
    if ($PSBoundParameters.ContainsKey('CloudReceiptAfterUtc')) {
        $receiptTime = [DateTimeOffset]::MinValue
        if (-not [DateTimeOffset]::TryParse($active.lastCloudReceiptAtUtc, [ref]$receiptTime) -or
            $receiptTime -le $CloudReceiptAfterUtc) {
            throw 'The active journal has no cloud receipt after the start of the controlled acquisition.'
        }
    }
    Write-Host 'Expected enrollment fingerprint and bound Windows assignment observed.'
}

if ($ExpectIngressTlsRefusal) {
    $deadline = [DateTimeOffset]::UtcNow.AddSeconds(25)
    $refused = $false
    do {
        $snapshot = & dotnet $probe snapshot
        if ($LASTEXITCODE -ne 0) { throw 'The private ingress assignment status request failed.' }
        $observed = $snapshot | ConvertFrom-Json -AsHashtable
        $refused = $observed.ownershipState -eq 'HELD' -and
            'OWNERSHIP_CLOUD_TLS_REFUSED' -in @($observed.issueCode, $observed.captureIssueCode)
        if (-not $refused) { Start-Sleep -Milliseconds 500 }
    } until ($refused -or [DateTimeOffset]::UtcNow -ge $deadline)
    if (-not $refused) { throw 'The isolated ownership lane did not report the expected ingress TLS refusal.' }
    if ($PSBoundParameters.ContainsKey('ExpectedPendingCaptureCount')) {
        if ('pendingRecords' -notin $observed.Keys -or 'pendingBytes' -notin $observed.Keys -or
            [long]$observed.pendingRecords -ne $ExpectedPendingCaptureCount -or [long]$observed.pendingBytes -le 0) {
            throw 'The V2 journal did not report the expected retained pending count during ingress refusal.'
        }
        foreach ($measure in @('unsettledCaptureCommands', 'uncertainCaptureCommands', 'heldCaptureFrames')) {
            if ($measure -notin $observed.Keys -or [long]$observed[$measure] -lt 0) {
                throw 'The V2 journal did not report all command and held-frame measures during ingress refusal.'
            }
        }
        Write-Host 'The local service reported retained V2 capture and review measures during ingress refusal.'
    }

    Write-Host 'The isolated ownership lane reported private ingress TLS refusal.'
}

Write-Host 'Windows enrollment channel authorization and input boundaries verified.'
