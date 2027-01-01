using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using DeviceConnect.Plugin.Runner;
using DeviceConnect.Plugin.Sdk;

try
{
    if (args is [var stage, var archive, var root, var lockDigest, var trustPath] &&
        stage is "stage" or "stage-capture")
    {
        var policy = JsonSerializer.Deserialize<PublisherPolicy>(File.ReadAllBytes(trustPath), PackageManifest.JsonOptions)
            ?? throw new InvalidDataException("PUBLISHER_POLICY_INVALID");
        if (policy.RevokedCertificateDigests.Any(digest => digest is null || !ParserWire.IsDigest(digest)))
            throw new InvalidDataException("PUBLISHER_POLICY_INVALID");
        using var authority = X509CertificateLoader.LoadCertificateFromFile(policy.AuthorityPath);
        var trust = new PublisherTrust(policy.PublisherId, authority, policy.SignerCertificateSha256,
            policy.RevocationSnapshotExpiresAt, policy.RevokedCertificateDigests.ToHashSet(StringComparer.Ordinal));
        var package = stage == "stage-capture"
            ? PackageArchive.VerifyCaptureAndStage(archive, root, lockDigest, RuntimeInformation.RuntimeIdentifier,
                trust, DateTimeOffset.UtcNow)
            : PackageArchive.VerifyAndStage(archive, root, lockDigest, RuntimeInformation.RuntimeIdentifier,
                trust, DateTimeOffset.UtcNow);
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            package.Manifest.Id,
            package.Manifest.Version,
            package.ManifestSha256,
            package.ArchiveSha256
        }, PackageManifest.JsonOptions));
        return 0;
    }

    if (args is [var pack, var publishPath, var evidencePath, var packageVersion, var platform, var publisher,
        var license, var signerPath, var signerKeyOrPassword, var output] && pack is "pack" or "pack-capture")
    {
        using var signer = Path.GetExtension(signerPath).Equals(".pem", StringComparison.OrdinalIgnoreCase)
            ? X509Certificate2.CreateFromPemFile(signerPath, signerKeyOrPassword)
            : X509CertificateLoader.LoadPkcs12FromFile(signerPath,
                File.ReadAllText(signerKeyOrPassword).TrimEnd('\r', '\n'),
                OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet);
        var manifestDigest = pack == "pack-capture"
            ? PackageBuilder.BuildCapture(publishPath, evidencePath, packageVersion, platform, publisher, license, signer, output)
            : PackageBuilder.Build(publishPath, evidencePath, packageVersion, platform, publisher, license, signer, output);
        Console.WriteLine(manifestDigest);
        return 0;
    }

    Console.Error.WriteLine("Usage: stage|stage-capture <archive> <absolute-root> <approved-manifest-sha256> <trust-json>");
    Console.Error.WriteLine("       pack|pack-capture <publish-directory> <evidence-directory> <package-version> <rid> <publisher-id> <license> <signer-pem|pfx> <key-pem|password-file> <output>");
    return 2;
}
catch (Exception error) when (error is IOException or CryptographicException or JsonException or
    InvalidDataException or UnauthorizedAccessException or ArgumentException or PlatformNotSupportedException)
{
    Console.Error.WriteLine("PLUGIN_PACKAGE_OPERATION_FAILED");
    return 1;
}

internal sealed record PublisherPolicy(
    [property: JsonRequired] string PublisherId,
    [property: JsonRequired] string AuthorityPath,
    [property: JsonRequired] string SignerCertificateSha256,
    [property: JsonRequired] DateTimeOffset RevocationSnapshotExpiresAt,
    [property: JsonRequired] string[] RevokedCertificateDigests);
