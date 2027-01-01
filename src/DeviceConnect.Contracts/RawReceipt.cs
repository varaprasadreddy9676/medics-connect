namespace DeviceConnect.Contracts;

public sealed record RawReceipt(
    string SchemaVersion,
    string ReceiptId,
    string RawId,
    string AssignmentId,
    string Generation,
    string Sequence,
    string Status,
    string PayloadSha256,
    int ByteLength,
    string ProfileLockSha256,
    string CloudReceivedAtUtc)
{
    public bool Matches(RawEnvelope envelope) =>
        SchemaVersion == "1.0" && Status == "DURABLE_RECEIVED" &&
        WireJson.IsId(ReceiptId) && WireJson.IsUtc(CloudReceivedAtUtc) &&
        RawId == envelope.RawId && AssignmentId == envelope.AssignmentId &&
        Generation == envelope.Generation && Sequence == envelope.Sequence &&
        PayloadSha256 == envelope.PayloadSha256 && ByteLength == envelope.ByteLength &&
        ProfileLockSha256 == envelope.ProfileLockSha256;
}
