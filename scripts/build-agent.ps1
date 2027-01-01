[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '../artifacts/windows/edge-service'),
    [ValidatePattern('^\d{1,3}\.\d{1,3}\.\d{1,5}$')]
    [string]$Version = '0.2.0'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne
    [Runtime.InteropServices.Architecture]::X64) {
    throw 'Build the Windows release binary on supported Windows x64.'
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$project = Join-Path $repo 'src/DeviceConnect.Edge.WindowsService/DeviceConnect.Edge.WindowsService.csproj'
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$buildArtifacts = Join-Path $repo 'artifacts/windows/publish-build'
Push-Location $repo
try {
    & dotnet restore $project -r win-x64 --locked-mode -p:SelfContained=true -p:UseCurrentRuntimeIdentifier=false `
        -p:NuGetLockFilePath=packages.win-x64.lock.json --artifacts-path $buildArtifacts
    if ($LASTEXITCODE) { throw 'The Windows SDK package restore failed.' }
    & dotnet publish $project -c Release -r win-x64 --self-contained true --no-restore -p:UseCurrentRuntimeIdentifier=false `
        -p:NuGetLockFilePath=packages.win-x64.lock.json "-p:Version=$Version" --artifacts-path $buildArtifacts -o $output
    if ($LASTEXITCODE) { throw 'The Windows service publish failed.' }
}
finally { Pop-Location }
