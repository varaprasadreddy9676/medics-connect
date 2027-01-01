Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = 'DeviceConnectEdge'
$ReaderGroup = 'DeviceConnect Status Readers'
$OperatorGroup = 'DeviceConnect Service Operators'
$ServiceAccount = "NT SERVICE\$ServiceName"
$DataRoot = Join-Path $env:ProgramData 'DeviceConnectEdge'
$BinaryRoot = Join-Path $env:ProgramFiles 'DeviceConnectEdge'
$RuntimeConfig = Join-Path $DataRoot 'config'
$RuntimeData = Join-Path $DataRoot 'data'
$WindowsSc = Join-Path $env:SystemRoot 'System32\sc.exe'

function Assert-ElevatedWindows {
    if (-not $IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne
        [Runtime.InteropServices.Architecture]::X64) {
        throw 'Use PowerShell 7 x64 on a supported Windows x64 target.'
    }

    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
        if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Windows administrator elevation is needed to register or test Device Connect Edge.'
        }
    }
    finally { $identity.Dispose() }
}

function Invoke-ServiceConfiguration {
    param([string[]]$Arguments)

    & $WindowsSc @Arguments
    if ($LASTEXITCODE -ne 0) { throw "SCM operation failed with exit code $LASTEXITCODE." }
}

function Wait-DeviceConnectServiceState {
    param([System.ServiceProcess.ServiceControllerStatus]$Status)

    $service = Get-Service -Name $ServiceName
    try {
        $service.WaitForStatus($Status, [TimeSpan]::FromSeconds(30))
    }
    finally { $service.Dispose() }
}

function Assert-OrdinaryItem {
    param([string]$Path)

    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw 'An installation path is a reparse point. Inspect the path before continuing.'
    }
}

function New-ProtectedDirectory {
    param(
        [string]$Path,
        [System.Security.Principal.SecurityIdentifier]$ServiceSid,
        [System.Security.AccessControl.FileSystemRights]$ServiceRights
    )
    $administrators = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $security = [System.Security.AccessControl.DirectorySecurity]::new()
    $security.SetOwner($administrators)
    $security.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    foreach ($id in @($administrators, $system)) {
        $security.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $id, 'FullControl', $inherit, 'None', 'Allow'))
    }
    $security.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $ServiceSid, $ServiceRights, $inherit, 'None', 'Allow'))

    $directory = [System.IO.DirectoryInfo]::new($Path)
    [System.IO.FileSystemAclExtensions]::Create($directory, $security)
    Assert-OrdinaryItem $Path
    $actual = [System.IO.FileSystemAclExtensions]::GetAccessControl($directory)
    $sections = [System.Security.AccessControl.AccessControlSections]'Owner,Access'
    if ($actual.GetSecurityDescriptorSddlForm($sections) -cne $security.GetSecurityDescriptorSddlForm($sections)) {
        throw 'An existing installation directory has unexpected ownership or permissions.'
    }
}
