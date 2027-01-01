using System.IO.Compression;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using DeviceConnect.Plugin.Sdk;

namespace DeviceConnect.Plugin.Runner;

public static partial class PackageArchive
{
    internal const int MaxFiles = 1024;
    private const long MaxArchiveBytes = 128L * 1024 * 1024;
    private const long MaxPayloadBytes = 256L * 1024 * 1024;
    private const int MaxMetadataBytes = 96 * 1024;

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9._-]{0,99}\z", RegexOptions.CultureInvariant)]
    private static partial Regex PathComponent();

    internal static bool IsPayloadPath(string value) =>
        value.Length <= 240 && (value.StartsWith("bin/", StringComparison.Ordinal) ||
            value.StartsWith("evidence/", StringComparison.Ordinal)) &&
        value.Split('/').All(component => !component.EndsWith('.') && PathComponent().IsMatch(component));

    public static StagedPackage VerifyAndStage(string archivePath, string stagingRoot, string expectedManifestSha256,
        string platform, PublisherTrust trust, DateTimeOffset time) =>
        VerifyAndStage(archivePath, stagingRoot, expectedManifestSha256, platform, trust, time, ParserPackageProfile.ReferenceLine);

    public static StagedPackage VerifyCaptureAndStage(string archivePath, string stagingRoot, string expectedManifestSha256,
        string platform, PublisherTrust trust, DateTimeOffset time) =>
        VerifyAndStage(archivePath, stagingRoot, expectedManifestSha256, platform, trust, time, ParserPackageProfile.ReferenceCapture);

    private static StagedPackage VerifyAndStage(string archivePath, string stagingRoot, string expectedManifestSha256,
        string platform, PublisherTrust trust, DateTimeOffset time, ParserPackageProfile profile)
    {
        if (OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The Build 01 package stager uses Unix file permissions.");
        ArgumentException.ThrowIfNullOrWhiteSpace(stagingRoot);
        if (!Path.IsPathFullyQualified(stagingRoot) || !ParserWire.IsDigest(expectedManifestSha256))
            throw new InvalidDataException("PACKAGE_APPROVAL_INVALID");

        var root = new DirectoryInfo(stagingRoot);
        const UnixFileMode unsafeRoot = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
        if (!root.Exists || root.LinkTarget is not null || (File.GetUnixFileMode(stagingRoot) & unsafeRoot) != 0)
            throw new InvalidDataException("PACKAGE_STAGE_ROOT_UNSAFE");

        using var archiveBytes = File.OpenRead(archivePath);
        if (archiveBytes.Length is <= 0 or > MaxArchiveBytes)
            throw new InvalidDataException("PACKAGE_ARCHIVE_SIZE");

        var archiveSha256 = Convert.ToHexStringLower(SHA256.HashData(archiveBytes));
        archiveBytes.Position = 0;
        using var archive = new ZipArchive(archiveBytes, ZipArchiveMode.Read);
        var entries = Index(archive);
        var manifestBytes = Metadata(entries, "manifest.json");
        var signature = Metadata(entries, "manifest.p7s");
        if (ParserWire.Sha256(manifestBytes) != expectedManifestSha256)
            throw new InvalidDataException("PACKAGE_APPROVAL_MISMATCH");
        trust.Verify(manifestBytes, signature, time);
        var manifest = PackageManifest.Read(manifestBytes);
        manifest.Validate(trust.PublisherId, platform, profile);

        var listed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (entries.Count != manifest.Files.Length || !entries.ContainsKey("evidence/sbom.json") ||
            !entries.ContainsKey("evidence/scan.json") || manifest.Files.Any(file =>
            !listed.Add(file.Path) || !entries.TryGetValue(file.Path, out var entry) || entry.FullName != file.Path))
            throw new InvalidDataException("PACKAGE_FILE_INVENTORY");

        const UnixFileMode privateDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        var staging = Path.Combine(stagingRoot, ".verify-" + Guid.NewGuid().ToString("N"));
        // Enforce one immutable import per catalog identity/version. Rollback selects an existing import.
        var destination = Path.Combine(stagingRoot, manifest.Id + "-" + manifest.Version);
        Directory.CreateDirectory(staging, privateDirectory);
        try
        {
            foreach (var file in manifest.Files)
            {
                var entry = entries[file.Path];
                var path = Path.Combine(staging, file.Path);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!, privateDirectory);
                using var input = entry.Open();
                using var output = new FileStream(path, new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
                });
                CopyAndVerify(input, output, entry.Length, file.Sha256);
                File.SetUnixFileMode(path, UnixFileMode.UserRead |
                    (file.Path == manifest.EntryPoint ? UnixFileMode.UserExecute : 0));
            }
            SaveMetadata(staging, "manifest.json", manifestBytes);
            SaveMetadata(staging, "manifest.p7s", signature);
            Directory.Move(staging, destination);
            return new StagedPackage(manifest, expectedManifestSha256, archiveSha256, destination);
        }
        finally
        {
            if (Directory.Exists(staging))
                Directory.Delete(staging, recursive: true);
        }
    }

    private static Dictionary<string, ZipArchiveEntry> Index(ZipArchive archive)
    {
        if (archive.Entries.Count is < 3 or > MaxFiles + 2)
            throw new InvalidDataException("PACKAGE_ARCHIVE_FILE_COUNT");

        var entries = new Dictionary<string, ZipArchiveEntry>(StringComparer.OrdinalIgnoreCase);
        long total = 0;
        foreach (var entry in archive.Entries)
        {
            var name = entry.FullName;
            // Explicit directory entries, links, devices, reparse points, and unknown attributes are refused.
            int unixType = (entry.ExternalAttributes >> 16) & 0xf000;
            bool windowsSpecial = (entry.ExternalAttributes & 0x410) != 0;
            if (unixType is not (0 or 0x8000) || windowsSpecial ||
                (name is not ("manifest.json" or "manifest.p7s") && !IsPayloadPath(name)) ||
                !entries.TryAdd(name, entry) || entry.Length < 0 || entry.Length > MaxPayloadBytes - total)
                throw new InvalidDataException("PACKAGE_ARCHIVE_ENTRY_REFUSED");

            total += entry.Length;
        }
        return entries;
    }

    private static byte[] Metadata(Dictionary<string, ZipArchiveEntry> entries, string name)
    {
        if (!entries.Remove(name, out var entry) || entry.FullName != name ||
            entry.Length is <= 0 or > MaxMetadataBytes)
            throw new InvalidDataException("PACKAGE_METADATA_INVALID");

        using var input = entry.Open();
        var bytes = new byte[(int)entry.Length];
        input.ReadExactly(bytes);
        if (input.ReadByte() != -1)
            throw new InvalidDataException("PACKAGE_METADATA_SIZE");
        return bytes;
    }

    private static void CopyAndVerify(Stream input, Stream output, long length, string expectedDigest)
    {
        var remaining = length;
        var buffer = new byte[8192];
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        while (remaining > 0)
        {
            int count = input.Read(buffer, 0, (int)Math.Min(remaining, buffer.Length));
            if (count == 0)
                throw new EndOfStreamException();
            remaining -= count;
            output.Write(buffer, 0, count);
            digest.AppendData(buffer, 0, count);
        }
        if (input.ReadByte() != -1 || Convert.ToHexStringLower(digest.GetHashAndReset()) != expectedDigest)
            throw new InvalidDataException("PACKAGE_FILE_DIGEST_MISMATCH");
        output.Flush();
    }

    [UnsupportedOSPlatform("windows")]
    private static void SaveMetadata(string directory, string name, byte[] bytes)
    {
        var path = Path.Combine(directory, name);
        using var stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            UnixCreateMode = UnixFileMode.UserRead
        });
        stream.Write(bytes);
    }
}

public sealed record StagedPackage(PackageManifest Manifest, string ManifestSha256, string ArchiveSha256, string Directory);
