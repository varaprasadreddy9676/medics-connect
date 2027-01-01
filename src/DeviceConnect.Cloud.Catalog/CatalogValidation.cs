using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Plugin.Runner;
using DeviceConnect.Plugin.Sdk;

internal static class CatalogValidation
{
    internal const int ArchiveLimit = 64 * 1024 * 1024;

    internal static bool Platform(string? platform) => platform is "linux-x64" or "linux-arm64";
    internal static bool PackageId(string? id) => id is { Length: >= 1 and <= 64 } && ParserWire.IsPluginId(id);
    internal static bool PackageVersion(string? version) =>
        version is { Length: <= 32 } && ParserWire.IsVersion(version) && Version.TryParse(version, out _);

    internal static bool Valid(CatalogDescriptorV3? descriptor) =>
        descriptor is { SchemaVersion: "3.0", Dependencies.Length: <= 8 } && PackageId(descriptor.PackageId) &&
        PackageVersion(descriptor.Version) && PublisherId(descriptor.PublisherId) && Platform(descriptor.Platform) &&
        WireJson.IsDigest(descriptor.ArchiveSha256) && WireJson.IsDigest(descriptor.ManifestSha256) &&
        DisplayName(descriptor.Model) && DisplayName(descriptor.Manufacturer) && DisplayName(descriptor.Protocol) &&
        descriptor.Dependencies.All(d => d is not null && PackageId(d.PackageId) && d.PackageId != descriptor.PackageId &&
            PackageVersion(d.Version) && d.Platform == descriptor.Platform && WireJson.IsDigest(d.ArchiveSha256)) &&
        descriptor.Dependencies.Select(d => d.PackageId).Distinct(StringComparer.Ordinal).Count() == descriptor.Dependencies.Length;

    internal static bool PublisherId(string? value) => value is { Length: >= 1 and <= 64 } && value[0] is >= 'a' and <= 'z' &&
        value.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '.' or '-');

    internal static bool DisplayName(string? value) =>
        value is { Length: >= 1 and <= 96 } && value == value.Trim() &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is ' ' or '.' or '_' or ':' or '/' or '+' or '-');

    internal static CatalogDescriptorV3? ReadDescriptor(byte[] bytes) =>
        JsonSerializer.Deserialize<CatalogDescriptorV3>(bytes, WireJson.Options);

    internal static string ReadSigner(byte[] descriptor, byte[] cmsBytes)
    {
        var cms = new SignedCms(new ContentInfo(descriptor), detached: true);
        cms.Decode(cmsBytes);
        if (cms.SignerInfos.Count != 1 || cms.SignerInfos[0].Certificate is not { } certificate)
            throw new InvalidDataException("CATALOG_SIGNER_INVALID");

        return WireJson.Sha256(certificate.RawData);
    }

    internal static ValidatedCatalogPackage Verify(CatalogDescriptorV3 descriptor, byte[] exactDescriptor,
        byte[] signature, string archive, PublisherTrust trust, DateTimeOffset now)
    {
        if (OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The catalog verifier requires the approved Unix package stager.");

        trust.Verify(exactDescriptor, signature, now);
        var cms = new SignedCms(new ContentInfo(exactDescriptor), detached: true);
        cms.Decode(signature);
        var certificates = cms.Certificates.Cast<X509Certificate2>().Append(trust.Authority).ToArray();
        if (certificates.Length is < 2 or > 8)
            throw new InvalidDataException("CATALOG_SIGNER_CHAIN_SIZE");
        var cutoff = new DateTimeOffset(certificates.Min(certificate => certificate.NotAfter.ToUniversalTime()));
        var anchor = WireJson.Sha256(trust.Authority.RawData);
        var chain = certificates.Select(certificate => WireJson.Sha256(certificate.RawData)).Distinct().ToArray();

        var parent = Directory.CreateTempSubdirectory("dc-catalog-stage-");
        try
        {
            var verified = descriptor.PackageId == "dc.parser.sim-capture"
                ? PackageArchive.VerifyCaptureAndStage(archive, parent.FullName, descriptor.ManifestSha256, descriptor.Platform, trust, now)
                : PackageArchive.VerifyAndStage(archive, parent.FullName, descriptor.ManifestSha256, descriptor.Platform, trust, now);
            var manifest = verified.Manifest;
            if (verified.ArchiveSha256 != descriptor.ArchiveSha256 || manifest.Id != descriptor.PackageId ||
                manifest.Version != descriptor.Version || manifest.PublisherId != descriptor.PublisherId ||
                manifest.Platform != descriptor.Platform || !DisplayName(manifest.License))
                throw new InvalidDataException("CATALOG_DESCRIPTOR_MISMATCH");

            var scan = manifest.Files.Single(file => file.Path == "evidence/scan.json").Sha256;
            var sbom = manifest.Files.Single(file => file.Path == "evidence/sbom.json").Sha256;
            var metadata = new CatalogPackageV3(manifest.Id, manifest.Version, manifest.Role, manifest.PublisherId,
                manifest.Platform, manifest.Contract.Major, manifest.Contract.Minor, manifest.Contract.MinHost,
                manifest.Contract.MaxHostExclusive, verified.ArchiveSha256, verified.ManifestSha256, manifest.License,
                manifest.Certification, "DRAFT", descriptor.Dependencies, null, 1, descriptor.Model, descriptor.Manufacturer,
                descriptor.Protocol, trust.SignerCertificateSha256, manifest.Capabilities, scan, manifest.TestManifestSha256, sbom);
            return new ValidatedCatalogPackage(metadata, cutoff, anchor, chain);
        }
        finally
        {
            parent.Delete(recursive: true);
        }
    }
}

internal sealed record ValidatedCatalogPackage(CatalogPackageV3 Metadata, DateTimeOffset SignerNotAfter,
    string TrustAnchorSha256, string[] ChainDigests);
