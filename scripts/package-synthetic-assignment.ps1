[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$SignedAssignmentDirectory,
    [Parameter(Mandatory)]
    [string]$Destination
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath $SignedAssignmentDirectory).Path
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
if ([IO.Path]::GetExtension($output) -ne '.zip' -or [IO.File]::Exists($output)) {
    throw 'Choose a new output ZIP path.'
}

$allowed = @{
    'assignment.json' = 16384
    'assignment.p7s' = 16384
    'profile-lock.json' = 65536
}
$inputs = foreach ($file in $allowed.Keys) {
    $item = Get-Item -LiteralPath (Join-Path $source $file) -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $item.Length -lt 1 -or $item.Length -gt $allowed[$file]) {
        throw 'The signed package inputs must be regular files within the protocol limits.'
    }
    $item.FullName
}
Compress-Archive -LiteralPath $inputs -DestinationPath $output -CompressionLevel Optimal
Get-FileHash -LiteralPath $output -Algorithm SHA256
