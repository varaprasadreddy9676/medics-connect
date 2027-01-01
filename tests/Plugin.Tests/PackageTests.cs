using System.Runtime.Versioning;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DeviceConnect.Plugin.Runner;
using DeviceConnect.Plugin.SampleParser;
using DeviceConnect.Plugin.Sdk;
using Xunit;

namespace DeviceConnect.Plugin.Tests;

public sealed class PackageTests
{
    [UnixFact]
    [UnsupportedOSPlatform("windows")]
    public async Task StageVerifiesAndExecutesTheIndependentlyCompiledParser()
    {
        var now = DateTimeOffset.UtcNow;
        var certificates = CreatePublisher(now);
        using var ca = certificates.Authority;
        using var signer = certificates.Signer;

        var directory = Directory.CreateTempSubdirectory("dc-a-");
        var source = directory.CreateSubdirectory("publish").FullName;
        var evidence = directory.CreateSubdirectory("evidence").FullName;
        var stage = directory.CreateSubdirectory("stage").FullName;
        File.SetUnixFileMode(stage, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var archive = Path.Combine(directory.FullName, "build.dcplugin");
        var applicationName = typeof(ReferenceParser).Assembly.GetName().Name!;
        var compiledDirectory = Path.GetDirectoryName(typeof(ReferenceParser).Assembly.Location)!;
        foreach (var file in Directory.EnumerateFiles(compiledDirectory))
        {
            var name = Path.GetFileName(file);
            if (name.StartsWith(applicationName, StringComparison.Ordinal) ||
                name.StartsWith("DeviceConnect.Plugin.Sdk.", StringComparison.Ordinal) ||
                name.StartsWith("Google.Protobuf.", StringComparison.Ordinal) ||
                name.StartsWith("Grpc.", StringComparison.Ordinal))
                File.Copy(file, Path.Combine(source, name));
        }
        var entryDigest = ParserWire.Sha256(File.ReadAllBytes(Path.Combine(source, applicationName)));
        foreach (var report in new[] { "tests.json", "sbom.json", "scan.json" })
            File.WriteAllText(Path.Combine(evidence, report), "{}");

        var platform = RuntimeInformation.RuntimeIdentifier;
        const string publisher = "fixture-publisher";
        var digest = PackageBuilder.Build(source, evidence, "1.0.0", platform, publisher, "fixture-only", signer, archive);
        var fingerprint = ParserWire.Sha256(signer.RawData);
        var trust = new PublisherTrust(publisher, ca, fingerprint, now.AddHours(1), new HashSet<string>());
        try
        {
            Assert.Throws<InvalidDataException>(() =>
                PackageArchive.VerifyAndStage(archive, stage, new string('1', 64), platform, trust, now));
            Assert.Throws<InvalidDataException>(() =>
                PackageArchive.VerifyAndStage(archive, stage, digest, platform,
                    trust with { RevokedCertificateDigests = new HashSet<string> { fingerprint } }, now));
            Assert.Throws<InvalidDataException>(() =>
                PackageArchive.VerifyAndStage(archive, stage, digest, platform,
                    trust with { RevocationSnapshotExpiresAt = now }, now));

            var traversal = Path.Combine(directory.FullName, "traversal.dcplugin");
            File.Copy(archive, traversal);
            using (var zip = ZipFile.Open(traversal, ZipArchiveMode.Update))
            using (var marker = new StreamWriter(zip.CreateEntry("bin/../../../escaped-marker.txt").Open()))
                marker.Write("synthetic traversal probe");
            var refusedArchive = Assert.Throws<InvalidDataException>(() =>
                PackageArchive.VerifyAndStage(traversal, stage, digest, platform, trust, now));
            Assert.Equal("PACKAGE_ARCHIVE_ENTRY_REFUSED", refusedArchive.Message);
            Assert.False(File.Exists(Path.Combine(directory.FullName, "escaped-marker.txt")));
            Assert.Empty(Directory.EnumerateFileSystemEntries(stage));

            var package = PackageArchive.VerifyAndStage(archive, stage, digest, platform, trust, now);
            Assert.Equal(digest, package.ManifestSha256);
            var executable = Path.Combine(package.Directory, package.Manifest.EntryPoint);
            Assert.Equal(entryDigest, ParserWire.Sha256(File.ReadAllBytes(executable)));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserExecute, File.GetUnixFileMode(executable));
            await ParserTests.RunParserExecutable(executable + ".dll", "1.0.0", digest);
            Assert.Throws<IOException>(() => PackageArchive.VerifyAndStage(archive, stage, digest, platform, trust, now));

            var second = Path.Combine(directory.FullName, "update.dcplugin");
            var secondDigest = PackageBuilder.Build(source, evidence, "1.0.1", platform, publisher, "fixture-only", signer, second);
            using (var zip = ZipFile.Open(second, ZipArchiveMode.Update))
            {
                zip.GetEntry(package.Manifest.EntryPoint)!.Delete();
                using var changed = new StreamWriter(zip.CreateEntry(package.Manifest.EntryPoint).Open());
                changed.Write("payload changed after signing");
            }
            Assert.Throws<InvalidDataException>(() =>
                PackageArchive.VerifyAndStage(second, stage, secondDigest, platform, trust, now));
            Assert.Equal(entryDigest, ParserWire.Sha256(File.ReadAllBytes(executable)));
            Assert.Single(Directory.EnumerateFileSystemEntries(stage));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
    [PublishedRolloutFact]
    [UnsupportedOSPlatform("windows")]
    public async Task ExactSignedPublishVersionsCanBeSelectedAndRolledBack()
    {
        var now = DateTimeOffset.UtcNow;
        var certificates = CreatePublisher(now);
        using var ca = certificates.Authority;
        using var signer = certificates.Signer;
        const string publisher = "fixture-publisher";
        var trust = new PublisherTrust(publisher, ca, ParserWire.Sha256(signer.RawData), now.AddHours(1), new HashSet<string>());
        var directory = Directory.CreateTempSubdirectory("dc-r-");
        try
        {
            var stage = directory.CreateSubdirectory("stage").FullName;
            var evidence = directory.CreateSubdirectory("evidence").FullName;
            foreach (var report in new[] { "tests.json", "sbom.json", "scan.json" })
                File.WriteAllText(Path.Combine(evidence, report), "{}");

            var old = Stage("1.0.0", Environment.GetEnvironmentVariable("DC_ROLLOUT_V100")!);
            var current = Stage("1.0.1", Environment.GetEnvironmentVariable("DC_ROLLOUT_V101")!);

            Assert.NotEqual(old.ManifestSha256, current.ManifestSha256);
            Assert.Equal(CoreHash(old), CoreHash(current));
            foreach (var selected in new[] { old, current, old })
            {
                var assembly = Path.Combine(selected.Directory, selected.Manifest.EntryPoint) + ".dll";
                await ParserTests.RunParserExecutable(assembly, selected.Manifest.Version, selected.ManifestSha256);
            }

            StagedPackage Stage(string version, string published)
            {
                var platform = RuntimeInformation.RuntimeIdentifier;
                var archive = Path.Combine(directory.FullName, version + ".dcplugin");
                var manifest = PackageBuilder.Build(published, evidence, version, platform, publisher,
                    "fixture-only", signer, archive);
                return PackageArchive.VerifyAndStage(archive, stage, manifest, platform, trust, now);
            }

            static string CoreHash(StagedPackage package) => ParserWire.Sha256(
                File.ReadAllBytes(Path.Combine(package.Directory, "bin", "DeviceConnect.Plugin.Sdk.dll")));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static (X509Certificate2 Authority, X509Certificate2 Signer) CreatePublisher(DateTimeOffset now)
    {
        using var caKey = RSA.Create(2048);
        var caRequest = new CertificateRequest("CN=Device Connect synthetic publisher CA", caKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        var ca = caRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));

        using var signerKey = RSA.Create(2048);
        var signerRequest = new CertificateRequest("CN=Device Connect synthetic test signer", signerKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        signerRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        signerRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
        {
            new("1.3.6.1.5.5.7.3.3")
        }, true));
        using var issued = signerRequest.Create(ca, now.AddHours(-1), now.AddHours(1), [1, 2, 3]);
        return (ca, issued.CopyWithPrivateKey(signerKey));

    }
}

[AttributeUsage(AttributeTargets.Method)]
public sealed class PublishedRolloutFactAttribute : FactAttribute
{
    public PublishedRolloutFactAttribute()
    {
        if (OperatingSystem.IsWindows() ||
            string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("DC_ROLLOUT_V100")) ||
            string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("DC_ROLLOUT_V101")))
            Skip = "Requires independent 1.0.0 and 1.0.1 Unix publish directories.";
    }
}
