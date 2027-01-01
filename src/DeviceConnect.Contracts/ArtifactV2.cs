using System.Globalization;
using System.Text;

namespace DeviceConnect.Contracts;

public static class ArtifactV2
{
    public const int PartBytes = 5 * 1024 * 1024;
    public const int MaxBytes = 256 * 1024 * 1024;
    public const int MaxParts = (MaxBytes + PartBytes - 1) / PartBytes;
    public const int MaxJsonBytes = 12_288;
    public const string PartDigestHeader = "X-DC-Part-Sha256";

    public static bool IsMediaType(string? type) => type is
        "application/pdf" or "image/png" or "image/jpeg" or "application/octet-stream" or
        "text/plain" or "text/csv" or "application/json" or "application/xml";

    public static int PartCount(long bytes) => bytes is > 0 and <= MaxBytes
        ? (int)((bytes + PartBytes - 1) / PartBytes)
        : throw new ArgumentOutOfRangeException(nameof(bytes));

    public static int ExpectedPartBytes(long bytes, int number)
    {
        if (number <= 0 || number > PartCount(bytes))
        {
            return 0;
        }

        return (int)Math.Min(PartBytes, bytes - (number - 1L) * PartBytes);
    }

    public static string ManifestDigest(IEnumerable<ArtifactPartV2> parts)
    {
        var canonical = new StringBuilder("dc-artifact-parts-v2");
        foreach (var part in parts)
        {
            canonical.Append('\n').Append(part.PartNumber.ToString(CultureInfo.InvariantCulture)).Append(':')
                .Append(part.ByteLength.ToString(CultureInfo.InvariantCulture)).Append(':').Append(part.PartSha256);
        }

        return WireJson.Sha256(Encoding.ASCII.GetBytes(canonical.ToString()));
    }
}

public sealed record ArtifactInitV2(
    string SchemaVersion,
    string RawId,
    string GatewayId,
    string AssignmentId,
    string Generation,
    string Sequence,
    string DeviceId,
    string ProfileLockSha256,
    string ConnectionEpoch,
    string ReceivedAtUtc,
    string MediaType,
    long ByteLength,
    string ArtifactSha256,
    string? SourceArtifactId)
{
    public bool IsValid() =>
        SchemaVersion == "2.0" && WireJson.IsId(RawId) && WireJson.IsId(GatewayId) && WireJson.IsId(AssignmentId) &&
        WireJson.IsLaneInteger(Generation) && WireJson.IsLaneInteger(Sequence) &&
        Sequence != "9223372036854775807" && WireJson.IsId(DeviceId) && WireJson.IsDigest(ProfileLockSha256) &&
        WireJson.IsId(ConnectionEpoch) && WireJson.IsUtc(ReceivedAtUtc) && ArtifactV2.IsMediaType(MediaType) &&
        ByteLength is > 0 and <= ArtifactV2.MaxBytes && WireJson.IsDigest(ArtifactSha256) &&
        (SourceArtifactId is null || WireJson.IsId(SourceArtifactId));
}

public sealed record ArtifactPartV2(int PartNumber, int ByteLength, string PartSha256)
{
    public bool IsValid() => PartNumber is > 0 and <= ArtifactV2.MaxParts && ByteLength is > 0 and <= ArtifactV2.PartBytes &&
        WireJson.IsDigest(PartSha256);
}

public sealed record ArtifactCompleteV2(string SchemaVersion, string ManifestSha256, ArtifactPartV2[] Parts)
{
    public bool IsValid()
    {
        if (SchemaVersion != "2.0" || !WireJson.IsDigest(ManifestSha256) ||
            Parts is not { Length: > 0 and <= ArtifactV2.MaxParts })
        {
            return false;
        }

        for (var index = 0; index < Parts.Length; index++)
        {
            if (Parts[index] is not { } part || !part.IsValid() || part.PartNumber != index + 1)
            {
                return false;
            }
        }

        return ManifestSha256 == ArtifactV2.ManifestDigest(Parts);
    }
}

public sealed record ArtifactUploadV2(
    string SchemaVersion,
    string UploadId,
    string RawId,
    string State,
    int PartSizeBytes,
    int PartCount,
    string ExpiresAtUtc,
    ArtifactPartV2[] StoredParts);

public sealed record ArtifactReceiptV2(
    string SchemaVersion,
    string ReceiptId,
    string RawId,
    string UploadId,
    string AssignmentId,
    string Generation,
    string Sequence,
    string Status,
    long ByteLength,
    string ArtifactSha256,
    string ManifestSha256,
    string ProfileLockSha256,
    string CloudReceivedAtUtc)
{
    public bool Matches(ArtifactInitV2 request, string expectedManifestSha256) =>
        SchemaVersion == "2.0" && Status == "DURABLE_RECEIVED" && WireJson.IsId(ReceiptId) && WireJson.IsId(UploadId) &&
        RawId == request.RawId && AssignmentId == request.AssignmentId && Generation == request.Generation && Sequence == request.Sequence &&
        ByteLength == request.ByteLength && ArtifactSha256 == request.ArtifactSha256 &&
        ProfileLockSha256 == request.ProfileLockSha256 && ManifestSha256 == expectedManifestSha256 && WireJson.IsDigest(ManifestSha256) && WireJson.IsUtc(CloudReceivedAtUtc);
}
