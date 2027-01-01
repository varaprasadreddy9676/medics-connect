[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [switch]$DisposableWindowsHost,
    [string]$PublishedDirectory = (Join-Path $PSScriptRoot '../artifacts/windows/edge-service')
)
. (Join-Path $PSScriptRoot 'windows-service-common.ps1')
Assert-ElevatedWindows
if (-not $DisposableWindowsHost -or (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -or
    (Test-Path -LiteralPath $DataRoot) -or (Test-Path -LiteralPath $BinaryRoot) -or
    (Get-LocalGroup -Name $OperatorGroup -ErrorAction SilentlyContinue) -or
    (Get-LocalGroup -Name $ReaderGroup -ErrorAction SilentlyContinue)) {
    throw 'Use a fresh disposable Windows x64 host without an existing installation, data directory, or Device Connect local group.'
}
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$publish = (Resolve-Path -LiteralPath $PublishedDirectory).Path
$testAccounts = [Collections.Generic.List[string]]::new()
$installAttempted = $false

function Invoke-LocalScmFixture {
    param([ValidateSet('operator', 'ordinary')][string]$Role, [string]$Probe)

    $user = 'dcscm-' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
    if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) { throw 'Local fixture name is already in use.' }
    $entropy = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
    $secret = [byte[]]::new(68)
    [Text.Encoding]::ASCII.GetBytes('Aa9!').CopyTo($secret, 0)
    $alphabet = [Text.Encoding]::ASCII.GetBytes('0123456789abcdef')
    for ($i = 0; $i -lt $entropy.Length; $i++) {
        $secret[4 + 2*$i] = $alphabet[$entropy[$i] -shr 4]
        $secret[5 + 2*$i] = $alphabet[$entropy[$i] -band 15]
    }
    $secure = [Security.SecureString]::new()
    $process = $null
    $started = $false
    try {
        foreach ($byte in $secret) { $secure.AppendChar([char]$byte) }
        $secure.MakeReadOnly()
        $testAccounts.Add($user)
        $newAccount = @{
            Name = $user
            Password = $secure
            AccountExpires = (Get-Date).AddHours(1)
            Description = 'Disposable Device Connect SCM authorization fixture'
        }
        $account = New-LocalUser @newAccount

        $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
        $operator = Get-LocalGroup -Name $OperatorGroup
        if (-not (Get-LocalGroupMember -SID $users | Where-Object { $_.SID -eq $account.SID })) {
            Add-LocalGroupMember -SID $users -Member $account
        }
        if ($Role -eq 'operator') {
            Add-LocalGroupMember -Group $operator -Member $account
        }

        $actual = @(foreach ($group in Get-LocalGroup) {
            if (Get-LocalGroupMember -Group $group | Where-Object { $_.SID -eq $account.SID }) { $group.SID.Value }
        })
        $expected = @($users.Value)
        if ($Role -eq 'operator') { $expected += $operator.SID.Value }
        if (Compare-Object -ReferenceObject $expected -DifferenceObject $actual) {
            throw 'The fixture account has unexpected local role placement.'
        }

        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = (Get-Command dotnet -CommandType Application | Select-Object -First 1).Source
        $start.UseShellExecute = $false
        $start.RedirectStandardInput = $true
        $start.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
        foreach ($arg in @($Probe, 'verify-service-operator', $user, $account.SID.Value, $Role)) {
            $start.ArgumentList.Add($arg)
        }
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $start
        $started = $process.Start()
        if (-not $started) { throw 'The native SCM probe did not start.' }
        try {
            $process.StandardInput.BaseStream.Write($secret, 0, $secret.Length)
            $process.StandardInput.BaseStream.Flush()
        }
        finally {
            $process.StandardInput.Dispose()
            [Array]::Clear($secret, 0, $secret.Length)
        }
        if (-not $process.WaitForExit(90000)) { throw 'The native SCM probe exceeded its deadline.' }
        if ($process.ExitCode -ne 0) { throw 'The native SCM authorization probe failed.' }
    }
    finally {
        [Array]::Clear($entropy, 0, $entropy.Length)
        [Array]::Clear($secret, 0, $secret.Length)
        $secure.Dispose()
        if ($process) {
            try {
                if ($started -and -not $process.HasExited) { $process.Kill($true); $process.WaitForExit(5000) | Out-Null }
            }
            finally { $process.Dispose() }
        }
    }
}

Push-Location $repo
try {
    $probeProject = 'tests/Windows.ServiceProbe/Windows.ServiceProbe.csproj'
    & dotnet build $probeProject -c Release -p:RestoreLockedMode=true
    if ($LASTEXITCODE -ne 0) { throw 'The native SCM probe build failed.' }
    $probe = (Resolve-Path 'tests/Windows.ServiceProbe/bin/Release/net10.0/Windows.ServiceProbe.dll').Path
    $installAttempted = $true
    & (Join-Path $PSScriptRoot 'install-agent-dev.ps1') -PublishedDirectory $publish
    Wait-DeviceConnectServiceState Running
    Invoke-LocalScmFixture -Role ordinary -Probe $probe
    Invoke-LocalScmFixture -Role operator -Probe $probe
    Wait-DeviceConnectServiceState Running
}
finally {
    $cleanupFailed = $false
    foreach ($user in $testAccounts) {
        try {
            $account = Get-LocalUser -Name $user -ErrorAction SilentlyContinue
            if ($account) { Remove-LocalUser -SID $account.SID }
        }
        catch { $cleanupFailed = $true; Write-Warning 'A randomized SCM fixture account could not be removed.' }
    }
    if ($installAttempted) {
        try {
            & (Join-Path $PSScriptRoot 'uninstall-agent.ps1')
            if (Test-Path -LiteralPath $DataRoot) {
                Assert-OrdinaryItem $DataRoot
                foreach ($entry in Get-ChildItem -LiteralPath $DataRoot -Force -Recurse) { Assert-OrdinaryItem $entry.FullName }
                Remove-Item -LiteralPath $DataRoot -Recurse -Force
            }
        }
        catch { $cleanupFailed = $true; Write-Warning 'The disposable SCM fixture service or data could not be removed.' }
        foreach ($name in @($OperatorGroup, $ReaderGroup)) {
            try {
                $group = Get-LocalGroup -Name $name -ErrorAction SilentlyContinue
                if ($group) { Remove-LocalGroup -SID $group.SID }
            }
            catch { $cleanupFailed = $true; Write-Warning 'A disposable SCM fixture group could not be removed.' }
        }
    }
    Pop-Location
    if ($cleanupFailed) { throw 'Discard the disposable Windows runner after fixture cleanup failed.' }
}
