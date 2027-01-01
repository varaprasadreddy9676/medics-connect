using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Plugin.Sdk;

namespace DeviceConnect.Plugin.Runner;

public static class PackageBuilder
{
    public static string Build(string publishDirectory, string evidenceDirectory, string version, string platform,
        string publisherId, string license, X509Certificate2 signer, string destination) =>
        Build(publishDirectory, evidenceDirectory, version, platform, publisherId, license, signer, destination,
            ParserPackageProfile.ReferenceLine);

    public static string BuildCapture(string publishDirectory, string evidenceDirectory, string version, string platform,
        string publisherId, string license, X509Certificate2 signer, string destination) =>
        Build(publishDirectory, evidenceDirectory, version, platform, publisherId, license, signer, destination,
            ParserPackageProfile.ReferenceCapture);

    private static string Build(string publishDirectory, string evidenceDirectory, string version, string platform,
        string publisherId, string license, X509Certificate2 signer, string destination, ParserPackageProfile profile)
    {
        var sources = ReadFiles(publishDirectory, "bin").Concat(ReadFiles(evidenceDirectory, "evidence"))
            .OrderBy(file => file.PackagePath, StringComparer.Ordinal).Take(PackageArchive.MaxFiles + 1).ToArray();

        if (sources.Length > PackageArchive.MaxFiles || sources.Any(file => !PackageArchive.IsPayloadPath(file.PackagePath)) ||
            sources.Select(file => file.PackagePath).Distinct(StringComparer.OrdinalIgnoreCase).Count() != sources.Length ||
            !sources.Any(file => file.PackagePath == "evidence/tests.json") ||
            !sources.Any(file => file.PackagePath == "evidence/sbom.json") ||
            !sources.Any(file => file.PackagePath == "evidence/scan.json"))
            throw new InvalidDataException("PACKAGE_BUILD_INVENTORY_INVALID");

        var files = sources.Select(file =>
        {
            using var data = File.OpenRead(file.SourcePath);
            return new PackageFile(file.PackagePath, Convert.ToHexStringLower(SHA256.HashData(data)));
        }).ToArray();
        var manifest = new PackageManifest(1, profile.PluginId, version, publisherId, profile.Contract,
            platform, "parser", profile.EntryPoint, [profile.Capability],
            new PackagePermissions("none", "private-scratch", [], "assigned-raw-read-only"), profile.Limits, files,
            license, files.Single(x => x.Path == "evidence/tests.json").Sha256, "SIMULATOR_ONLY");
        manifest.Validate(publisherId, platform, profile);

        var bytes = JsonSerializer.SerializeToUtf8Bytes(manifest, PackageManifest.JsonOptions);
        var cms = new SignedCms(new ContentInfo(bytes), detached: true);
        var cmsSigner = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, signer)
        {
            IncludeOption = X509IncludeOption.EndCertOnly,
            DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1")
        };
        cms.ComputeSignature(cmsSigner, silent: true);

        var path = Path.GetFullPath(destination);
        var temporary = path + "." + Guid.NewGuid().ToString("N");
        try
        {
            using (var target = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var archive = new ZipArchive(target, ZipArchiveMode.Create))
            {
                using (var entry = archive.CreateEntry("manifest.json").Open())
                    entry.Write(bytes);
                using (var entry = archive.CreateEntry("manifest.p7s").Open())
                    entry.Write(cms.Encode());
                foreach (var (source, name) in sources)
                    archive.CreateEntryFromFile(source, name);
            }
            File.Move(temporary, path);
        }
        finally
        {
            File.Delete(temporary);
        }

        return ParserWire.Sha256(bytes);
    }

    private static IEnumerable<(string SourcePath, string PackagePath)> ReadFiles(string path, string prefix)
    {
        var directory = new DirectoryInfo(path);
        if (!directory.Exists || directory.LinkTarget is not null)
            throw new InvalidDataException("PACKAGE_BUILD_DIRECTORY_INVALID");

        foreach (var child in directory.EnumerateFileSystemInfos())
        {
            if (child.Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new InvalidDataException("PACKAGE_BUILD_LINK_REFUSED");

            var name = prefix + "/" + child.Name;
            if (name.Length > 240)
                throw new InvalidDataException("PACKAGE_BUILD_PATH_INVALID");

            if (child is DirectoryInfo nested)
            {
                foreach (var file in ReadFiles(nested.FullName, name))
                    yield return file;
            }
            else
            {
                yield return (child.FullName, name);
            }
        }
    }
}
