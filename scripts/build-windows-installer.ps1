[CmdletBinding()]
param(
    [ValidatePattern('^\d{1,3}\.\d{1,3}\.\d{1,5}$')]
    [string]$Version = '0.2.0',
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '../artifacts/windows/installer'),
    [ValidatePattern('^[a-fA-F0-9]{40}$')]
    [string]$SigningCertificateThumbprint,
    [string]$SigningTool,
    [Parameter(Mandatory)]
    [string]$AssignmentAuthorityCertificate
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne
    [Runtime.InteropServices.Architecture]::X64) {
    throw 'Build the Windows Installer artifacts on Windows x64.'
}
if ($SigningCertificateThumbprint -and (-not $SigningTool -or
    -not (Test-Path -LiteralPath $SigningTool -PathType Leaf))) {
    throw 'Provide an authorized Windows SDK signtool.exe path for the specified signing certificate.'
}
if ($SigningTool -and -not $SigningCertificateThumbprint) { throw 'A signing certificate must be selected explicitly.' }
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$release = Join-Path $output $Version
$stage = Join-Path $repo ('artifacts/windows/installer-build/' + [Guid]::NewGuid().ToString('N'))
$edge = Join-Path $stage 'edge'
$desktop = Join-Path $stage 'desktop'
$desktopBuild = Join-Path $stage 'desktop-build'
[IO.Directory]::CreateDirectory($release) | Out-Null

$sign = @()
if ($SigningCertificateThumbprint) {
    $tool = (Resolve-Path -LiteralPath $SigningTool).Path
    $sign = @("-p:SignerThumbprint=$SigningCertificateThumbprint", "-p:SigningTool=$tool")
}

function Invoke-DotNet {
    param([string[]]$Arguments)
    & dotnet @Arguments
    if ($LASTEXITCODE) { throw "The .NET build operation failed with exit code $LASTEXITCODE." }
}

Push-Location $repo
try {
    & (Join-Path $PSScriptRoot 'build-agent.ps1') -OutputDirectory $edge -Version $Version
    $authorityPath = (Resolve-Path -LiteralPath $AssignmentAuthorityCertificate).Path
    $authority = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificateFromFile($authorityPath)
    try {
        $keyUsage = $authority.Extensions | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509KeyUsageExtension] }
        if (@($keyUsage).Count -ne 1 -or -not ($keyUsage.KeyUsages -band
            [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature) -or
            $authority.RawData.Length -gt 8192) {
            throw 'Provide an approved public assignment-signing certificate with digital signature usage.'
        }
        [IO.File]::WriteAllBytes((Join-Path $edge 'approved-assignment-authority.cer'), $authority.RawData)
    }
    finally { $authority.Dispose() }
    $project = 'src/DeviceConnect.Desktop/DeviceConnect.Desktop.csproj'
    Invoke-DotNet @('restore', $project, '-r', 'win-x64', '--locked-mode', '-p:SelfContained=true', '-p:UseCurrentRuntimeIdentifier=false',
        '-p:NuGetLockFilePath=packages.win-x64.lock.json', '--artifacts-path', $desktopBuild)
    Invoke-DotNet @('publish', $project, '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true', '--no-restore', '-p:UseCurrentRuntimeIdentifier=false',
        '-p:NuGetLockFilePath=packages.win-x64.lock.json', "-p:Version=$Version", '--artifacts-path', $desktopBuild, '-o', $desktop)

    # WiX 7 enforces EULA acceptance itself. Use the build account's authorized WiX acceptance.
    $msiProject = 'installer/wix/Msi/DeviceConnect.wixproj'
    $bundleProject = 'installer/wix/Bundle/DeviceConnectSetup.wixproj'
    Invoke-DotNet @('restore', $msiProject, '--locked-mode')
    Invoke-DotNet @('restore', $bundleProject, '--locked-mode')
    $msiArgs = @('build', $msiProject, '-c', 'Release', '--no-restore', "-p:OutputPath=$release",
        "-p:EdgePublish=$edge", "-p:DesktopPublish=$desktop", "-p:DeviceConnectVersion=$Version") + $sign
    Invoke-DotNet $msiArgs
    $msi = (Resolve-Path -LiteralPath (Join-Path $release 'DeviceConnect.msi')).Path
    $bundleArgs = @('build', $bundleProject, '-c', 'Release', '--no-restore', "-p:OutputPath=$release",
        "-p:DeviceConnectMsi=$msi", "-p:DeviceConnectVersion=$Version") + $sign
    Invoke-DotNet $bundleArgs
    $bundle = (Resolve-Path -LiteralPath (Join-Path $release 'DeviceConnectSetup.exe')).Path

    $inventory = foreach ($artifact in @($msi, $bundle)) {
        $signature = Get-AuthenticodeSignature -LiteralPath $artifact
        if ($SigningCertificateThumbprint -and (-not $signature.SignerCertificate -or
                $signature.SignerCertificate.Thumbprint -ne $SigningCertificateThumbprint)) {
            throw 'An expected Authenticode signature was not emitted.'
        }
        [ordered]@{
            file = [IO.Path]::GetFileName($artifact)
            byteLength = (Get-Item -LiteralPath $artifact).Length
            sha256 = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
            authenticodeStatus = $signature.Status.ToString()
        }
    }
    $manifest = [ordered]@{
        version = $Version
        platform = 'win-x64'
        channel = 'development'
        artifacts = @($inventory)
    }
    $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $release 'installer-manifest.json')
    Write-Host "Device Connect development installer artifacts are available in $release."
}
finally { Pop-Location }
