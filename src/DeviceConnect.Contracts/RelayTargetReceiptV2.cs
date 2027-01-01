using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace DeviceConnect.Contracts;

public sealed record RelayTargetReceiptV2(string SchemaVersion, Guid TenantId, Guid FacilityId, Guid RelayId,
    Guid RouteId, Guid DestinationId, string GrantEpoch, Guid HandoffId, Guid EventId, Guid ResultId, int Revision,
    string RepresentationSha256, Guid AttemptId, string IdempotencyKey, Guid ApplicationReceiptId, string Outcome,
    string ExternalCommitRef, string ObservedAtUtc)
{
    public bool IsValid() => SchemaVersion == "2.0" && TenantId != Guid.Empty && FacilityId != Guid.Empty &&
        RelayId != Guid.Empty && RouteId != Guid.Empty && DestinationId != Guid.Empty && WireJson.IsLaneInteger(GrantEpoch) &&
        HandoffId != Guid.Empty && EventId != Guid.Empty && ResultId != Guid.Empty && Revision > 0 && AttemptId != Guid.Empty &&
        ApplicationReceiptId != Guid.Empty && WireJson.IsDigest(RepresentationSha256) &&
        IdempotencyKey == ExpectedIdempotencyKey(TenantId, FacilityId, RouteId, DestinationId, EventId) &&
        Outcome is "APPLICATION_CONFIRMED" or "APPLICATION_REJECTED" && WireJson.IsUtc(ObservedAtUtc) &&
        ExternalCommitRef is { Length: >= 1 and <= 128 } &&
        ExternalCommitRef.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.' or '/' or ':');

    public static string ExpectedIdempotencyKey(Guid tenant, Guid facility, Guid route, Guid destination, Guid eventId) =>
        WireJson.Sha256(Encoding.UTF8.GetBytes($"dc-relay-target-v2|{tenant:D}|{facility:D}|{route:D}|{destination:D}|{eventId:D}"));
}

public sealed record RelayTargetReceiptSubmissionV2(string BodyBase64, string SignatureBase64)
{
    public const int MaxBodyBytes = 2048;
    public const int MaxSignatureBytes = 3800;
    public const int MaxEnvelopeBytes = 8192;

    private static readonly JsonSerializerOptions EnvelopeOptions = new(WireJson.Options)
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public byte[] Encode() => JsonSerializer.SerializeToUtf8Bytes(this, EnvelopeOptions);

    public static RelayTargetReceiptSubmissionV2? Decode(ReadOnlySpan<byte> encoded)
    {
        if (encoded.Length is < 1 or > MaxEnvelopeBytes)
            return null;
        try
        {
            var submission = JsonSerializer.Deserialize<RelayTargetReceiptSubmissionV2>(encoded, WireJson.Options);
            return submission is not null && encoded.SequenceEqual(submission.Encode()) &&
                submission.DecodeParts() is not null ? submission : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public (byte[] Body, byte[] Signature)? DecodeParts()
    {
        var body = DecodeBase64(BodyBase64, MaxBodyBytes);
        var signature = DecodeBase64(SignatureBase64, MaxSignatureBytes);
        return body is not null && signature is not null ? (body, signature) : null;
    }

    private static byte[]? DecodeBase64(string? value, int maximum)
    {
        if (value is not { Length: >= 4 } || value.Length > (maximum + 2) / 3 * 4)
            return null;
        var bytes = new byte[maximum];
        return Convert.TryFromBase64String(value, bytes, out var count) && count > 0 &&
            Convert.ToBase64String(bytes.AsSpan(0, count)) == value ? bytes[..count] : null;
    }
}

public sealed record RelayTargetReceiptAcceptanceV2(string SchemaVersion, string State, Guid EventId,
    Guid ApplicationReceiptId, Guid CloudAcceptanceId, string AuthenticatedEvidenceSha256, string CloudAcceptedAtUtc);
