[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [switch]$DisposableWindowsHost,
    [switch]$VerifyEnrollmentChannel,
    [switch]$VerifyMaintenanceBoundary
)
. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
Assert-ElevatedWindows
if (-not $DisposableWindowsHost -or (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -or
    (Test-Path -LiteralPath $DataRoot) -or (Test-Path -LiteralPath $BinaryRoot)) {
    throw 'Use a fresh disposable Windows x64 host without an existing Device Connect installation.'
}

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$fixture = Join-Path ([System.IO.Path]::GetTempPath()) ('dc-synthetic-' + [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($fixture) | Out-Null
$certificate = $null
$maintenanceDigest = $null
$peer = $null
$receiver = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$peerTime = [TimeSpan]::FromSeconds(20)
$frame = "DC1|MID=SIM-WINDOWS-1|CTX=TEST-ORDER-1|R=15.0|L=16.00`n"
$expected = 'ACK|SIM-WINDOWS-1'

function Get-Status {
    $snapshot = & dotnet $script:probe snapshot
    if ($LASTEXITCODE) { throw 'The service could not return an authenticated status snapshot.' }
    return $snapshot | ConvertFrom-Json
}

function Test-MaintenanceHoldGuard {
    param([string]$Agent, [string]$HoldPath, [string]$AssignmentDigest)

    $PSNativeCommandUseErrorActionPreference = $false
    if ((Get-Content -LiteralPath $HoldPath -Raw) -cne $AssignmentDigest -or
        -not (Get-Acl -LiteralPath $HoldPath).AreAccessRulesProtected) {
        throw 'The Windows hold marker did not retain the expected binding and protected ACL.'
    }
    $differentAssignment = if ($AssignmentDigest -eq ('0' * 64)) { '1' * 64 } else { '0' * 64 }
    & $Agent --release-capture-maintenance $differentAssignment 2>$null
    if ($LASTEXITCODE -ne 1 -or -not (Test-Path -LiteralPath $HoldPath -PathType Leaf)) {
        throw 'A different assignment must not release the hold.'
    }

    $guard = [IO.File]::Open($HoldPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        & $Agent --release-capture-maintenance $AssignmentDigest 2>$null
        if ($LASTEXITCODE -ne 1 -or -not (Test-Path -LiteralPath $HoldPath -PathType Leaf)) {
            throw 'The Windows Setup guard must prevent a concurrent hold release.'
        }
    } finally {
        $guard.Dispose()
    }
}

function Send-SyntheticFrame {
    param([System.Net.Sockets.TcpClient]$Peer, [bool]$Split)

    $encoding = [Text.Encoding]::ASCII
    $stream = $Peer.GetStream()
    $stream.ReadTimeout = 5000
    $stream.WriteTimeout = 5000
    $bytes = $encoding.GetBytes($frame)
    if ($Split) {
        $stream.Write($bytes, 0, 6)
        Start-Sleep -Milliseconds 200
        $stream.Write($bytes, 6, $bytes.Length - 6)
    } else {
        $stream.Write($bytes, 0, $bytes.Length)
    }
    $text = [IO.StreamReader]::new($stream, $encoding, $false, 256, $true)
    try {
        if ($text.ReadLine() -cne $expected) { throw 'The synthetic frame did not receive its durable ACK.' }
    }
    finally { $text.Dispose() }
}

Push-Location $repo
try {
    & (Join-Path $PSScriptRoot 'build-agent.ps1')
    $probeProject = 'tests/Windows.ServiceProbe/Windows.ServiceProbe.csproj'
    & dotnet restore $probeProject --locked-mode
    if ($LASTEXITCODE) { throw 'The Windows probe package restore failed.' }
    & dotnet build $probeProject -c Release --no-restore
    if ($LASTEXITCODE) { throw 'The Windows probe build failed.' }
    $script:probe = (Resolve-Path 'tests/Windows.ServiceProbe/bin/Release/net10.0/Windows.ServiceProbe.dll').Path

    $receiver.Start()
    $port = $receiver.LocalEndpoint.Port
    $certificate = New-SelfSignedCertificate -Subject ('CN=DC synthetic assignment ' + [Guid]::NewGuid()) `
        -KeyAlgorithm RSA -KeyLength 3072 -Type Custom -KeyUsage DigitalSignature `
        -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddHours(2)
    [IO.File]::WriteAllBytes((Join-Path $fixture 'assignment-authority.cer'),
        $certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    $profile = [Text.Encoding]::UTF8.GetBytes('{"reference":"windows-service-synthetic"}')
    [IO.File]::WriteAllBytes((Join-Path $fixture 'profile-lock.json'), $profile)
    $profileHash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($profile)).ToLowerInvariant()
    $assignment = [ordered]@{
        syntheticOnly = $true
        tenantId = [Guid]::NewGuid().ToString('D')
        gatewayId = [Guid]::NewGuid().ToString('D')
        assignmentId = [Guid]::NewGuid().ToString('D')
        generation = 1
        deviceId = [Guid]::NewGuid().ToString('D')
        profileLockSha256 = $profileHash
        notBeforeUtc = [DateTimeOffset]::UtcNow.AddMinutes(-1).ToString('O')
        expiresAtUtc = [DateTimeOffset]::UtcNow.AddHours(1).ToString('O')
        cloudOrigin = 'https://localhost:9443/'
        gatewayCertificateSha256 = ('f' * 64)
        tcpPort = $port
        serial = $null
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($assignment | ConvertTo-Json -Compress))
    [Reflection.Assembly]::Load('System.Security.Cryptography.Pkcs') | Out-Null
    $message = [System.Security.Cryptography.Pkcs.SignedCms]::new(
        [System.Security.Cryptography.Pkcs.ContentInfo]::new($bytes), $true)
    $signer = [System.Security.Cryptography.Pkcs.CmsSigner]::new($certificate)
    $signer.IncludeOption = [System.Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
    $signer.DigestAlgorithm = [System.Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
    $message.ComputeSignature($signer, $true)
    [IO.File]::WriteAllBytes((Join-Path $fixture 'assignment.json'), $bytes)
    [IO.File]::WriteAllBytes((Join-Path $fixture 'assignment.p7s'), $message.Encode())

    & (Join-Path $PSScriptRoot 'install-agent-dev.ps1') -ProvisioningDirectory $fixture
    $service = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
    if ($service.StartName -cne $ServiceAccount -or $service.State -ne 'Running' -or
        $service.StartMode -ne 'Auto') {
        throw 'The running service identity or boot startup mode differs from the required configuration.'
    }

    $peer = $receiver.AcceptTcpClientAsync().WaitAsync($peerTime).GetAwaiter().GetResult()
    Send-SyntheticFrame -Peer $peer -Split $true
    $first = Get-Status
    if ($first.configurationState -ne 'BOUND' -or $first.cloudState -ne 'CLIENT_CERT_UNAVAILABLE' -or
        [int]$first.pendingRecords -ne 1) {
        throw 'The native status did not show one encrypted offline record under the signed assignment.'
    }
    & (Join-Path $PSScriptRoot 'test-named-pipe-ipc.ps1') -ProbeDll $script:probe
    if ($VerifyEnrollmentChannel) {
        $enrollmentFixtures = Join-Path $fixture 'enrollment-fixtures'
        & dotnet run --project tests/Windows.EnrollmentProbe -c Release -p:RestoreLockedMode=true -- --write-trust-fixtures $enrollmentFixtures
        if ($LASTEXITCODE) { throw 'Could not create the disposable enrollment certificate fixture.' }

        $agentPath = Join-Path $BinaryRoot 'DeviceConnect.Edge.WindowsService.exe'
        $installedPolicy = Join-Path $RuntimeConfig 'enrollment-policy.json'
        & $agentPath --install-enrollment-trust (Join-Path $enrollmentFixtures 'wrong-pin')
        if ($LASTEXITCODE -ne 1 -or (Test-Path -LiteralPath $installedPolicy)) {
            throw 'Wrong-pin enrollment trust was not refused before policy publication.'
        }

        & (Join-Path $PSScriptRoot 'test-windows-enrollment-channel.ps1') -ProbeDll $script:probe `
            -ApprovedTrustBundle (Join-Path $enrollmentFixtures 'approved')
        $approvedHash = (Get-FileHash -LiteralPath $installedPolicy -Algorithm SHA256).Hash
        & $agentPath --install-enrollment-trust (Join-Path $enrollmentFixtures 'changed-facility')
        if ($LASTEXITCODE -ne 1 -or (Get-FileHash -LiteralPath $installedPolicy -Algorithm SHA256).Hash -cne $approvedHash) {
            throw 'A second site was able to change the installed enrollment policy.'
        }
        Assert-OrdinaryItem $installedPolicy
        $trustStatus = & $agentPath --enrollment-status
        if ($LASTEXITCODE -ne 0 -or ($trustStatus | ConvertFrom-Json).stage -ne 'Ready') {
            throw 'The installed Windows service did not reach operator-grant readiness with the approved trust.'
        }
    }


    if ($VerifyMaintenanceBoundary) {
        $maintenanceAgent = Join-Path $BinaryRoot 'DeviceConnect.Edge.WindowsService.exe'
        $holdPath = Join-Path $RuntimeConfig 'capture-maintenance.hold'
        $fixtureDigest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
        & $maintenanceAgent --hold-capture-for-maintenance $fixtureDigest
        if ($LASTEXITCODE -ne 0) { throw 'The native service fixture could not create the maintenance hold.' }
        $maintenanceDigest = $fixtureDigest
        Test-MaintenanceHoldGuard -Agent $maintenanceAgent -HoldPath $holdPath -AssignmentDigest $maintenanceDigest
    }

    $peer.Dispose()
    $peer = $null
    Restart-Service -Name $ServiceName
    Wait-DeviceConnectServiceState Running
    $peer = $receiver.AcceptTcpClientAsync().WaitAsync($peerTime).GetAwaiter().GetResult()
    Send-SyntheticFrame -Peer $peer -Split $false
    $restarted = Get-Status
    if ([int]$restarted.pendingRecords -ne 1 -or $restarted.pendingBytes -ne $first.pendingBytes) {
        throw 'The journal did not retain and deduplicate the exact frame across SCM restart.'
    }

    if ($maintenanceDigest) {
        Test-MaintenanceHoldGuard -Agent $maintenanceAgent -HoldPath $holdPath -AssignmentDigest $maintenanceDigest
        $checkpoint = & $maintenanceAgent --maintenance-journal-checkpoint $maintenanceDigest
        $exitCode = $LASTEXITCODE
        $sample = $checkpoint | ConvertFrom-Json -AsHashtable
        if ($exitCode -ne 1 -or $sample.outcome -cne 'CAPTURE_STATUS_UNVERIFIED' -or $sample['journalCheckpointSha256']) {
            throw 'The active legacy service must not issue a V2 journal checkpoint.'
        }
        & $maintenanceAgent --release-capture-maintenance $maintenanceDigest
        if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $holdPath)) {
            throw 'The Windows hold did not release after the guard was closed.'
        }
        $maintenanceDigest = $null
        Write-Host 'Windows hold ACL, assignment binding, protection from concurrent release, SCM restart and legacy checkpoint refusal passed.'
    }

    $wrappedKey = Get-ChildItem -LiteralPath $RuntimeData -Filter '*.dpapi' -File
    if (@($wrappedKey).Count -ne 1) { throw 'Expected one protected key envelope.' }
    & dotnet $script:probe verify-key-denied $wrappedKey.FullName
    if ($LASTEXITCODE) { throw 'The service journal key could not be proven user-scoped.' }

    & (Join-Path $PSScriptRoot 'uninstall-agent.ps1')
    if ((Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -or
        -not (Test-Path -LiteralPath $wrappedKey.FullName -PathType Leaf) -or
        -not (Get-ChildItem -LiteralPath $RuntimeData -Filter '*.sqlite' -File)) {
        throw 'Uninstall did not unregister the service while preserving the journal and its key.'
    }
    Write-Host 'Windows SCM identity, signed configuration, offline ACK, restart retention, local gRPC ACLs, DPAPI and uninstall retention passed.'
}
finally {
    try {
        if ($peer) { $peer.Dispose() }
        $receiver.Stop()
        if ($maintenanceDigest) {
            & $maintenanceAgent --release-capture-maintenance $maintenanceDigest 2>$null
        }
        if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
            & (Join-Path $PSScriptRoot 'uninstall-agent.ps1')
        }
    }
    finally {
        if ($certificate) { Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $certificate.Thumbprint) -DeleteKey }
        Remove-Item -LiteralPath $fixture -Recurse
        Pop-Location
    }
}
