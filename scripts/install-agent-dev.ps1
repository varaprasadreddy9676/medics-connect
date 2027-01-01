[CmdletBinding()]
param(
    [string]$PublishedDirectory = (Join-Path $PSScriptRoot '../artifacts/windows/edge-service'),
    [string]$ProvisioningDirectory,
    [string]$AssignmentAuthorityCertificate,
    [string]$OwnershipDirectory
)
. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
Assert-ElevatedWindows

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    throw 'Device Connect Edge is already registered. Use the existing service or explicitly uninstall it first.'
}
$publish = (Resolve-Path -LiteralPath $PublishedDirectory).Path
$serviceExecutable = 'DeviceConnect.Edge.WindowsService.exe'
if (-not (Test-Path -LiteralPath (Join-Path $publish $serviceExecutable) -PathType Leaf)) {
    throw 'The self-contained Windows x64 publish is missing its service executable.'
}
Assert-OrdinaryItem $publish
foreach ($entry in Get-ChildItem -LiteralPath $publish -Force -Recurse) {
    Assert-OrdinaryItem $entry.FullName
}
Assert-OrdinaryItem $env:ProgramData
Assert-OrdinaryItem $env:ProgramFiles

$createdService = $false
try {
    $binaryPath = '"' + (Join-Path $BinaryRoot $serviceExecutable) + '"'
    Invoke-ServiceConfiguration @('create', $ServiceName, 'binPath=', $binaryPath,
        'start=', 'disabled', 'obj=', $ServiceAccount, 'DisplayName=', 'Device Connect Edge')
    $createdService = $true
    $serviceSid = [System.Security.Principal.NTAccount]::new($ServiceAccount).Translate(
        [System.Security.Principal.SecurityIdentifier])
    if (-not (Get-LocalGroup -Name $ReaderGroup -ErrorAction SilentlyContinue)) {
        New-LocalGroup -Name $ReaderGroup -Description 'Read-only local status for Device Connect Edge' | Out-Null
    }

    if (-not (Get-LocalGroup -Name $OperatorGroup -ErrorAction SilentlyContinue)) {
        New-LocalGroup -Name $OperatorGroup -Description 'Device Connect Edge service control' | Out-Null
    }
    New-ProtectedDirectory $BinaryRoot $serviceSid ReadAndExecute

    if (Get-ChildItem -LiteralPath $BinaryRoot -Force | Select-Object -First 1) {
        throw 'The protected binary directory already has content. Inspect the prior installation before replacing it.'
    }
    foreach ($entry in Get-ChildItem -LiteralPath $publish -Force) {
        Copy-Item -LiteralPath $entry.FullName -Destination $BinaryRoot -Recurse
    }

    & (Join-Path $BinaryRoot $serviceExecutable) --prepare-data
    if ($LASTEXITCODE) { throw 'The authorized workstation storage and SCM preparation failed.' }

    if ($ProvisioningDirectory -and $AssignmentAuthorityCertificate) {
        throw 'Use either the signed assignment directory or a public certificate for graphical first-run.'
    }
    if ($AssignmentAuthorityCertificate) {
        $authority = (Resolve-Path -LiteralPath $AssignmentAuthorityCertificate).Path
        Assert-OrdinaryItem $authority
        $target = Join-Path $RuntimeConfig 'assignment-authority.cer'
        if (Test-Path -LiteralPath $target) { throw 'An existing assignment authority is retained.' }
        $certificate = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificateFromFile($authority)
        try {
            [IO.File]::WriteAllBytes($target, $certificate.RawData)
        }
        finally { $certificate.Dispose() }
    }
    if ($ProvisioningDirectory) {
        $config = (Resolve-Path -LiteralPath $ProvisioningDirectory).Path
        if (Get-ChildItem -LiteralPath $RuntimeConfig -Force | Select-Object -First 1) {
            throw 'Existing signed provisioning is retained. Inspect it before replacing configuration.'
        }
        Assert-OrdinaryItem $config
        $files = @('assignment-authority.cer', 'assignment.json', 'assignment.p7s', 'profile-lock.json')
        foreach ($file in $files) { Assert-OrdinaryItem (Join-Path $config $file) }
        foreach ($file in $files) {
            $target = Join-Path $RuntimeConfig $file
            Copy-Item -LiteralPath (Join-Path $config $file) -Destination $target
            $permissions = Get-Acl -LiteralPath $target
            $permissions.SetOwner([System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
            if ($file -eq 'assignment.json') {
                $operatorSid = (Get-LocalGroup -Name $OperatorGroup).SID
                $permissions.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                    $operatorSid, 'ReadAttributes', 'Allow'))
            }
            Set-Acl -LiteralPath $target -AclObject $permissions
        }
    }

    $authorityPath = Join-Path $RuntimeConfig 'assignment-authority.cer'
    if (Test-Path -LiteralPath $authorityPath -PathType Leaf) {
        Assert-OrdinaryItem $authorityPath
        $authorityAcl = Get-Acl -LiteralPath $authorityPath
        $authorityAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        $operatorSid = (Get-LocalGroup -Name $OperatorGroup).SID
        $authorityAcl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $operatorSid, 'Read', 'Allow'))
        Set-Acl -LiteralPath $authorityPath -AclObject $authorityAcl
    }

    if ($OwnershipDirectory) {
        $ownershipSource = (Resolve-Path -LiteralPath $OwnershipDirectory).Path
        Assert-OrdinaryItem $ownershipSource
        $ownershipFiles = [ordered]@{
            'ownership-assignment-authority.cer' = 8192
            'ownership-freshness-authority.cer' = 8192
            'ownership-grant.json' = 16384
            'ownership-grant.p7s' = 32768
            'ownership-v2.json' = 4096
        }
        if (Test-Path -LiteralPath (Join-Path $ownershipSource 'capture-command-authority.cer')) {
            $ownershipFiles['capture-command-authority.cer'] = 8192
        }
        foreach ($file in $ownershipFiles.Keys) {
            $inputFile = Join-Path $ownershipSource $file
            Assert-OrdinaryItem $inputFile
            $entry = Get-Item -LiteralPath $inputFile
            if ($entry.PSIsContainer -or $entry.Length -lt 1 -or $entry.Length -gt $ownershipFiles[$file] -or
                (Test-Path -LiteralPath (Join-Path $RuntimeConfig $file))) {
                throw 'Ownership provisioning requires bounded signed inputs and a fresh protected configuration.'
            }
        }
        foreach ($file in $ownershipFiles.Keys) {
            $destination = Join-Path $RuntimeConfig $file
            Copy-Item -LiteralPath (Join-Path $ownershipSource $file) -Destination $destination
            $permissions = Get-Acl -LiteralPath $destination
            $permissions.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
            Set-Acl -LiteralPath $destination -AclObject $permissions
        }
    }

    if (-not [System.Diagnostics.EventLog]::SourceExists($ServiceName)) {
        [System.Diagnostics.EventLog]::CreateEventSource($ServiceName, 'Application')
    }
    Invoke-ServiceConfiguration @('failure', $ServiceName, 'reset=', '86400',
        'actions=', 'restart/5000/restart/30000/none/0')
    Invoke-ServiceConfiguration @('failureflag', $ServiceName, '1')
    Invoke-ServiceConfiguration @('config', $ServiceName, 'start=', 'delayed-auto')
    Start-Service -Name $ServiceName
    Wait-DeviceConnectServiceState Running
}
catch {
    if ($createdService) {
        Stop-Service -Name $ServiceName -ErrorAction SilentlyContinue
        & $WindowsSc delete $ServiceName | Out-Null
    }
    throw
}
