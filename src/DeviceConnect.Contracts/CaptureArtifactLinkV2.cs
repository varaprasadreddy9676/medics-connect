namespace DeviceConnect.Contracts;

public sealed record CaptureArtifactLinkAssertionV2(
    string SchemaVersion,
    string CaptureRawId,
    string CommandId,
    string DeviceSessionId,
    string IssuanceId,
    string ContextId,
    int ContextVersion,
    string GatewayId,
    string AssignmentId,
    string Generation,
    string DeviceId,
    string ProfileLockSha256,
    string ArtifactRawId,
    string UploadId,
    string ArtifactReceiptId,
    string ArtifactSha256,
    string ArtifactManifestSha256)
{
    public bool IsValid() =>
        SchemaVersion == "2.0" && WireJson.IsId(CaptureRawId) && WireJson.IsId(CommandId) &&
        WireJson.IsId(DeviceSessionId) && WireJson.IsId(IssuanceId) && WireJson.IsId(ContextId) && ContextVersion > 0 &&
        WireJson.IsId(GatewayId) && WireJson.IsId(AssignmentId) && WireJson.IsLaneInteger(Generation) &&
        WireJson.IsId(DeviceId) && WireJson.IsDigest(ProfileLockSha256) && WireJson.IsId(ArtifactRawId) &&
        WireJson.IsId(UploadId) && WireJson.IsId(ArtifactReceiptId) && WireJson.IsDigest(ArtifactSha256) &&
        WireJson.IsDigest(ArtifactManifestSha256);
}

public sealed record CaptureArtifactLinkReplyV2(
    string SchemaVersion,
    string Outcome,
    string? ReasonCode,
    string CaptureRawId,
    string ArtifactRawId,
    string LinkedAtUtc);
