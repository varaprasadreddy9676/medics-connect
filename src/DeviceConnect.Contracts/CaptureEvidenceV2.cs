namespace DeviceConnect.Contracts;

public sealed record CaptureEvidenceEnvelopeV2(
    string SchemaVersion,
    string DeviceSessionId,
    string ContextId,
    string IssuanceId,
    int ContextVersion,
    string CorrelationSha256,
    string RawId,
    string AssignmentId,
    string Generation,
    string Sequence,
    string DeviceId,
    string GatewayId,
    string ProfileLockSha256,
    string ReceivedAtUtc,
    int ByteLength,
    string PayloadSha256,
    string PayloadBase64)
{
    public (byte[] Payload, ReferenceCaptureFrameV2 Frame) Decode(Guid? expectedCommandId)
    {
        if (SchemaVersion != "2.0" || !WireJson.IsId(DeviceSessionId) || !WireJson.IsId(ContextId) ||
            !WireJson.IsId(IssuanceId) || ContextVersion <= 0 || !WireJson.IsDigest(CorrelationSha256) ||
            !WireJson.IsId(RawId) || !WireJson.IsId(AssignmentId) || !WireJson.IsLaneInteger(Generation) ||
            !WireJson.IsLaneInteger(Sequence) || Sequence == "9223372036854775807" ||
            !WireJson.IsId(DeviceId) || !WireJson.IsId(GatewayId) || !WireJson.IsDigest(ProfileLockSha256) ||
            !WireJson.IsUtc(ReceivedAtUtc) || ByteLength is < 1 or > ReferenceCaptureFrameV2.MaximumBytes ||
            PayloadBase64 is not { Length: >= 4 and <= 5464 } || !WireJson.IsDigest(PayloadSha256))
        {
            throw new WireException("INVALID_CAPTURE_EVIDENCE");
        }

        byte[] payload;
        try
        {
            payload = Convert.FromBase64String(PayloadBase64);
        }
        catch (FormatException)
        {
            throw new WireException("INVALID_CAPTURE_EVIDENCE");
        }

        if (Convert.ToBase64String(payload) != PayloadBase64 || payload.Length != ByteLength || WireJson.Sha256(payload) != PayloadSha256)
        {
            throw new WireException("CAPTURE_PAYLOAD_MISMATCH");
        }

        var frame = ReferenceCaptureFrameV2.Parse(payload);
        if (frame.CommandId != expectedCommandId || frame.DeviceSessionId.ToString("D") != DeviceSessionId ||
            frame.ContextId.ToString("D") != ContextId || frame.IssuanceId.ToString("D") != IssuanceId ||
            frame.ContextVersion != ContextVersion || frame.CorrelationSha256 != CorrelationSha256)
        {
            throw new WireException("CAPTURE_ORIGINAL_BINDING_MISMATCH");
        }

        return (payload, frame);
    }
}

public sealed record CaptureEvidenceReceiptV2(
    string SchemaVersion, string ReceiptId, string? CommandId, string RawId, string AssignmentId,
    string Generation, string Sequence, string Status, string PayloadSha256, int ByteLength,
    string ProfileLockSha256, string CloudReceivedAtUtc)
{
    public bool Matches(CaptureEvidenceEnvelopeV2 evidence, Guid? commandId) =>
        SchemaVersion == "2.0" && Status == "DURABLE_RECEIVED" && CommandId == commandId?.ToString("D") &&
        WireJson.IsId(ReceiptId) && RawId == evidence.RawId && AssignmentId == evidence.AssignmentId &&
        Generation == evidence.Generation && Sequence == evidence.Sequence && PayloadSha256 == evidence.PayloadSha256 &&
        ByteLength == evidence.ByteLength && ProfileLockSha256 == evidence.ProfileLockSha256 && WireJson.IsUtc(CloudReceivedAtUtc);
}
