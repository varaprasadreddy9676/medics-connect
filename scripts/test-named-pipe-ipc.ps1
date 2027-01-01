[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$ProbeDll
)
. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
Assert-ElevatedWindows
Wait-DeviceConnectServiceState Running
$probe = (Resolve-Path -LiteralPath $ProbeDll).Path
& dotnet $probe snapshot
if ($LASTEXITCODE) { throw 'The authorized local gRPC roundtrip failed.' }
& dotnet $probe verify-pipe-denied
if ($LASTEXITCODE) { throw 'An unprivileged native pipe connection was not positively denied.' }
& dotnet $probe verify-control-denied
if ($LASTEXITCODE) { throw 'An unprivileged Windows token was not positively denied service-control rights.' }
