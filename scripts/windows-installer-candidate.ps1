function Confirm-ArtifactSignature {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$SignerThumbprint)
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate -or
        $signature.SignerCertificate.Thumbprint -ine $SignerThumbprint) {
        throw "The signature for $([IO.Path]::GetFileName($Path)) did not match the authorized trusted signer."
    }
    return $signature.SignerCertificate.Thumbprint
}

function Confirm-CandidateManifest {
    param([Parameter(Mandatory)][string]$SetupPath, [Parameter(Mandatory)][string]$Version,
        [string]$ExpectedRevision, [Parameter(Mandatory)][string]$SignerThumbprint)

    $folder = Split-Path -Parent $SetupPath
    $manifestPath = Join-Path $folder 'installer-manifest.json'
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -AsHashtable
    if ($manifest -isnot [System.Collections.IDictionary] -or $manifest['platform'] -cne 'win-x64' -or
        $manifest['channel'] -cne 'pilot-candidate' -or $manifest['version'] -cne $Version -or
        $manifest['artifacts'] -isnot [array] -or $manifest['artifacts'].Count -ne 2 -or
        [IO.Path]::GetFileName($SetupPath) -ine 'DeviceConnectSetup.exe') {
        throw 'Choose an unmodified Windows x64 pilot release folder for the selected version.'
    }

    $revision = $manifest['sourceRevision']
    if (($null -ne $revision -and ($revision -isnot [string] -or $revision -cnotmatch '^(?:[a-f0-9]{40}|[a-f0-9]{64})$')) -or
        ($ExpectedRevision -and $revision -cne $ExpectedRevision)) {
        throw 'The installer manifest does not identify the expected release revision.'
    }

    $verifiedArtifacts = foreach ($name in @('DeviceConnect.msi', 'DeviceConnectSetup.exe')) {
        $entries = @($manifest['artifacts'] | Where-Object {
            $_ -is [System.Collections.IDictionary] -and $_['file'] -ceq $name
        })
        if ($entries.Count -ne 1) { throw "The installer manifest must list $name exactly once." }
        $entry = $entries[0]
        $artifactPath = Join-Path $folder $name
        $artifact = Get-Item -LiteralPath $artifactPath
        $digest = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($artifact -isnot [IO.FileInfo] -or $entry['authenticodeStatus'] -cne 'Valid' -or
            $entry['signerThumbprint'] -ine $SignerThumbprint -or
            $entry['byteLength'] -ne $artifact.Length -or
            $entry['sha256'] -ine $digest) {
            throw "The installer manifest does not match $name."
        }
        $signer = Confirm-ArtifactSignature -Path $artifactPath -SignerThumbprint $SignerThumbprint
        [ordered]@{ file = $name; byteLength = $artifact.Length; sha256 = $digest; signerThumbprint = $signer }
    }
    return [pscustomobject]@{ SourceRevision = $revision; Artifacts = @($verifiedArtifacts) }
}

function Get-AuthorizedSetup {
    param([Parameter(Mandatory)][string]$Path, [string]$Version, [string]$ExpectedRevision,
        [string]$SignerThumbprint, [switch]$RequireManifest)
    $fullPath = (Resolve-Path -LiteralPath $Path).Path
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf) -or
        [IO.Path]::GetExtension($fullPath) -ine '.exe') {
        throw 'Select a Device Connect Setup EXE.'
    }
    $artifacts = @()
    $revision = $null
    if ($RequireManifest) {
        $candidate = Confirm-CandidateManifest -SetupPath $fullPath -Version $Version -ExpectedRevision $ExpectedRevision -SignerThumbprint $SignerThumbprint
        $artifacts = $candidate.Artifacts
        $revision = $candidate.SourceRevision
    }
    elseif ($SignerThumbprint) {
        Confirm-ArtifactSignature -Path $fullPath -SignerThumbprint $SignerThumbprint | Out-Null
    }
    $setupDigest = if ($RequireManifest) {
        ($artifacts | Where-Object { $_.file -ceq 'DeviceConnectSetup.exe' }).sha256
    } else {
        (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    return [pscustomobject]@{
        Path = $fullPath; Version = $Version; SourceRevision = $revision; Artifacts = $artifacts; SetupSha256 = $setupDigest
    }
}

function Open-VerifiedSetup {
    param([Parameter(Mandatory)]$Candidate, [string]$SignerThumbprint)

    $stream = [IO.File]::Open($Candidate.Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()
        if ($digest -cne $Candidate.SetupSha256) { throw 'Setup changed after its candidate was validated.' }
        if ($SignerThumbprint) { Confirm-ArtifactSignature -Path $Candidate.Path -SignerThumbprint $SignerThumbprint | Out-Null }
        return $stream
    }
    catch {
        $stream.Dispose()
        throw
    }
}

function Confirm-InstalledReleaseSource {
    param([Parameter(Mandatory)][string]$InstallDirectory, [Parameter(Mandatory)][string]$Version,
        [Parameter(Mandatory)][string]$SourceRevision)

    foreach ($component in @('Edge', 'Desktop')) {
        $releaseFile = Get-Item -LiteralPath (Join-Path $InstallDirectory "$component\release-source.json")
        Assert-OrdinaryItem $releaseFile.FullName
        if ($releaseFile -isnot [IO.FileInfo] -or $releaseFile.Length -lt 1 -or $releaseFile.Length -gt 512) {
            throw "Installed $component release metadata is outside its expected size."
        }
        $metadata = Get-Content -LiteralPath $releaseFile.FullName -Raw | ConvertFrom-Json -AsHashtable
        if ($metadata -isnot [System.Collections.IDictionary] -or $metadata.Count -ne 3 -or
            $metadata['schemaVersion'] -cne '1.0' -or
            $metadata['version'] -cne $Version -or $metadata['sourceRevision'] -cne $SourceRevision) {
            throw "Installed $component release metadata differs from the trusted candidate inventory."
        }
    }
}
