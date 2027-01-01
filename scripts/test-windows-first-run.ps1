[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [switch]$DisposableWindowsHost,
    [Parameter(Mandatory)]
    [string]$DesktopPath,
    [switch]$CaptureScreenshots,
    [switch]$MeasureRefreshPerformance
)
. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
Assert-ElevatedWindows
& (Join-Path $PSScriptRoot 'assert-windows-interactive-desktop.ps1')
if (-not $DisposableWindowsHost -or
    (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $DataRoot) -or
    (Test-Path -LiteralPath $BinaryRoot)) {
    throw 'An interactive, clean, disposable Windows x64 test host is required.'
}

$stage = Join-Path ([IO.Path]::GetTempPath()) ('dc-first-run-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($stage) | Out-Null
$authority = $null
$client = $null
try {
    $authority = New-SelfSignedCertificate -Subject ('CN=DC synthetic assignment ' + [Guid]::NewGuid()) `
        -Type Custom -KeyUsage DigitalSignature -CertStoreLocation 'Cert:\CurrentUser\My'
    $client = New-SelfSignedCertificate -Subject ('CN=DC synthetic client ' + [Guid]::NewGuid()) `
        -Type Custom -KeyUsage DigitalSignature -CertStoreLocation 'Cert:\LocalMachine\My' `
        -Provider 'Microsoft Software Key Storage Provider' -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.2')
    $authorityFile = Join-Path $stage 'assignment-authority.cer'
    [IO.File]::WriteAllBytes($authorityFile, $authority.RawData)

    & (Join-Path $PSScriptRoot 'build-agent.ps1')
    & (Join-Path $PSScriptRoot 'install-agent-dev.ps1') -AssignmentAuthorityCertificate $authorityFile
    $identity = [Security.Principal.NTAccount]::new($ServiceAccount).Translate([Security.Principal.SecurityIdentifier])
    $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($client)
    try {
        $keyPath = Join-Path (Join-Path $env:ProgramData 'Microsoft\Crypto\Keys') $key.Key.UniqueName
    }
    finally { $key.Dispose() }
    $acl = Get-Acl -LiteralPath $keyPath
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity, 'Read', 'Allow'))
    Set-Acl -LiteralPath $keyPath -AclObject $acl

    [Reflection.Assembly]::Load('System.Security.Cryptography.Pkcs') | Out-Null
    $payload = Join-Path $stage 'payload'
    [IO.Directory]::CreateDirectory($payload) | Out-Null
    $profile = [Text.Encoding]::UTF8.GetBytes('{"reference":"windows-first-run-synthetic"}')
    [IO.File]::WriteAllBytes((Join-Path $payload 'profile-lock.json'), $profile)
    $assignment = [ordered]@{
        syntheticOnly = $true
        tenantId = [Guid]::NewGuid().ToString('D')
        gatewayId = [Guid]::NewGuid().ToString('D')
        assignmentId = [Guid]::NewGuid().ToString('D')
        generation = 1
        deviceId = [Guid]::NewGuid().ToString('D')
        profileLockSha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($profile)).ToLowerInvariant()
        notBeforeUtc = [DateTimeOffset]::UtcNow.AddMinutes(-1).ToString('O')
        expiresAtUtc = [DateTimeOffset]::UtcNow.AddHours(1).ToString('O')
        cloudOrigin = 'https://localhost:9443/'
        gatewayCertificateSha256 = $client.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256).ToLowerInvariant()
        tcpPort = 5077
    }
    $good = Join-Path $stage 'valid.zip'
    $bad = Join-Path $stage 'unusable-key.zip'
    foreach ($target in @($good, $bad)) {
        if ($target -eq $bad) { $assignment.gatewayCertificateSha256 = 'f' * 64 }
        $bytes = [Text.Encoding]::UTF8.GetBytes(($assignment | ConvertTo-Json -Compress))
        $cms = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($bytes), $true)
        $signer = [Security.Cryptography.Pkcs.CmsSigner]::new($authority)
        $signer.IncludeOption = [Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
        $signer.DigestAlgorithm = [Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
        $cms.ComputeSignature($signer, $true)
        [IO.File]::WriteAllBytes((Join-Path $payload 'assignment.json'), $bytes)
        [IO.File]::WriteAllBytes((Join-Path $payload 'assignment.p7s'), $cms.Encode())
        & (Join-Path $PSScriptRoot 'package-synthetic-assignment.ps1') -SignedAssignmentDirectory $payload -Destination $target | Out-Null
    }

    # Use the Windows inbox UI Automation assemblies in their matching .NET Framework host.
    $desktopProbe = Join-Path $PSScriptRoot 'test-windows-desktop.ps1'
    $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $desktop = (Resolve-Path -LiteralPath $DesktopPath).Path
    $probeArguments = @('-NoProfile', '-NonInteractive', '-STA', '-File', $desktopProbe,
        '-DesktopPath', $desktop, '-DisposableWindowsHost', '-SyntheticProvisioningPackage', $good,
        '-UnusableClientPackage', $bad)
    if ($CaptureScreenshots) { $probeArguments += '-CaptureScreenshots' }
    if ($MeasureRefreshPerformance) { $probeArguments += '-MeasureRefreshPerformance' }
    & $windowsPowerShell @probeArguments
    if ($LASTEXITCODE -ne 0) { throw "The native graphical first-run probe failed with exit code $LASTEXITCODE." }
}
finally {
    try {
        if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
            & (Join-Path $PSScriptRoot 'uninstall-agent.ps1')
        }
    }
    finally {
        if ($client) { Remove-Item -LiteralPath ('Cert:\LocalMachine\My\' + $client.Thumbprint) -DeleteKey }
        if ($authority) { Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $authority.Thumbprint) -DeleteKey }
        Remove-Item -LiteralPath $stage -Recurse
    }
}
