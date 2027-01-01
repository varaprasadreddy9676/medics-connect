using System.Text.Json;
using System.Text.Json.Serialization;
using DeviceConnect.Plugin.Sdk;

namespace DeviceConnect.Plugin.Runner;

public sealed record PackageManifest(
    [property: JsonRequired] int ManifestVersion,
    [property: JsonRequired] string Id,
    [property: JsonRequired] string Version,
    [property: JsonRequired] string PublisherId,
    [property: JsonRequired] PackageContract Contract,
    [property: JsonRequired] string Platform,
    [property: JsonRequired] string Role,
    [property: JsonRequired] string EntryPoint,
    [property: JsonRequired] string[] Capabilities,
    [property: JsonRequired] PackagePermissions Permissions,
    [property: JsonRequired] PackageLimits Limits,
    [property: JsonRequired] PackageFile[] Files,
    [property: JsonRequired] string License,
    [property: JsonRequired] string TestManifestSha256,
    [property: JsonRequired] string Certification)
{
    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
        MaxDepth = 12
    };

    internal static PackageManifest Read(byte[] bytes)
    {
        using var tree = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = JsonOptions.MaxDepth });
        RejectDuplicateKeys(tree.RootElement);
        return tree.Deserialize<PackageManifest>(JsonOptions)
            ?? throw new InvalidDataException("PACKAGE_MANIFEST_INVALID");
    }

    internal void Validate(string publisherId, string platform)
    {
        if (ManifestVersion != 1 || !ParserWire.IsPluginId(Id) || !ParserWire.IsVersion(Version) ||
            PublisherId != publisherId || Platform != platform ||
            Role != "parser" || Certification != "SIMULATOR_ONLY" ||
            Contract is not { Id: ParserWire.ContractId, Major: 1, Minor: 0 } ||
            !ParserWire.IsVersion(Contract.MinHost) || !ParserWire.IsVersion(Contract.MaxHostExclusive) ||
            System.Version.Parse(Contract.MinHost) > System.Version.Parse("1.0.0") ||
            System.Version.Parse(Contract.MaxHostExclusive) <= System.Version.Parse("1.0.0") ||
            Capabilities is not ["parse"] ||
            Permissions is not { Network: "none", Filesystem: "private-scratch",
                Access: "assigned-raw-read-only", Secrets: [] } ||
            Limits is not { MaxInputBytes: ParserWire.MaxPayloadBytes,
                DeadlineMs: 2000, MaxConcurrency: ParserWire.MaxConcurrency, MemoryMiB: 256 } ||
            License.Length is < 1 or > 128 ||
            !ParserWire.IsDigest(TestManifestSha256) || Files.Length is 0 or > PackageArchive.MaxFiles ||
            !EntryPoint.StartsWith("bin/", StringComparison.Ordinal) ||
            Files.Any(file => file is null || !PackageArchive.IsPayloadPath(file.Path) ||
                !ParserWire.IsDigest(file.Sha256)) ||
            !Files.Any(file => file.Path == EntryPoint) ||
            !Files.Any(file => file.Path == "evidence/tests.json" && file.Sha256 == TestManifestSha256))
            throw new InvalidDataException("PACKAGE_MANIFEST_UNSUPPORTED");
    }

    private static void RejectDuplicateKeys(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in value.EnumerateObject())
            {
                if (!names.Add(property.Name))
                    throw new InvalidDataException("PACKAGE_MANIFEST_DUPLICATE");
                RejectDuplicateKeys(property.Value);
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
        {
            foreach (var element in value.EnumerateArray())
                RejectDuplicateKeys(element);
        }
    }
}

public sealed record PackageContract(
    [property: JsonRequired] string Id,
    [property: JsonRequired] int Major,
    [property: JsonRequired] int Minor,
    [property: JsonRequired] string MinHost,
    [property: JsonRequired] string MaxHostExclusive);

public sealed record PackagePermissions(
    [property: JsonRequired] string Network,
    [property: JsonRequired] string Filesystem,
    [property: JsonRequired] string[] Secrets,
    [property: JsonRequired] string Access);

public sealed record PackageLimits(
    [property: JsonRequired] int MaxInputBytes,
    [property: JsonRequired] int DeadlineMs,
    [property: JsonRequired] int MaxConcurrency,
    [property: JsonRequired] int MemoryMiB);

public sealed record PackageFile(
    [property: JsonRequired] string Path,
    [property: JsonRequired] string Sha256);
