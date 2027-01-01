namespace DeviceConnect.Contracts;

public sealed record RawEnvelope(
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
    string Protocol,
    string MediaType,
    string? SourceMessageId,
    int ByteLength,
    string PayloadSha256,
    string PayloadBase64)
{
    public byte[] DecodePayload()
    {
        if (SchemaVersion != "1.0")
            throw new WireException("UNSUPPORTED_SCHEMA");

        if (!WireJson.IsId(RawId) || !WireJson.IsId(GatewayId) ||
            !WireJson.IsId(AssignmentId) || !WireJson.IsId(DeviceId) ||
            !WireJson.IsId(ConnectionEpoch) || !WireJson.IsLaneInteger(Generation) ||
            !WireJson.IsLaneInteger(Sequence) || !WireJson.IsDigest(ProfileLockSha256) ||
            !WireJson.IsUtc(ReceivedAtUtc) || Protocol != "dc.sim.line.v1" ||
            MediaType != "text/plain" ||
            (SourceMessageId is not null && !WireJson.IsSourceMessageId(SourceMessageId)) ||
            !WireJson.IsDigest(PayloadSha256) || ByteLength is < 1 or > WireJson.MaxPayloadBytes ||
            PayloadBase64 is not { Length: >= 4 and <= 87_384 })
        {
            throw new WireException("INVALID_ENVELOPE");
        }

        byte[] payload;
        try
        {
            payload = Convert.FromBase64String(PayloadBase64);
        }
        catch (FormatException)
        {
            throw new WireException("INVALID_ENVELOPE");
        }

        if (Convert.ToBase64String(payload) != PayloadBase64)
            throw new WireException("INVALID_ENVELOPE");

        if (payload.Length != ByteLength || WireJson.Sha256(payload) != PayloadSha256)
            throw new WireException("HASH_OR_LENGTH_MISMATCH");

        return payload;
    }
}

public sealed class WireException(string code) : FormatException(code)
{
    public string Code { get; } = code;
}
