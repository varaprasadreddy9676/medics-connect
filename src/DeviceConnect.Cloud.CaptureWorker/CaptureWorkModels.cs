using DeviceConnect.Plugin.Contracts.Capture.V2;

namespace DeviceConnect.Cloud.CaptureWorker;

public readonly record struct CaptureWorkerScope(Guid TenantId, Guid FacilityId);

public sealed record CapturePackageBinding(string Version, string ManifestSha256, string ArchiveSha256,
    string MappingVersion, string Issuer);

public sealed record CaptureParsingLease(CaptureWorkerScope Scope, Guid RawId, Guid AssignmentId,
    long Generation, long Sequence, Guid GatewayId, Guid DeviceId, string ProfileLockSha256,
    Guid? CommandId, Guid SessionId, Guid ContextId, int ContextVersion, string OriginalContextIssuer, string MessageId, Guid ReceiptId,
    DateTime CloudReceivedAt, string? OriginalCaptureTime, string EnvelopeJson, byte[] Payload,
    Guid AttemptId, int AttemptNumber, int FailedAttempts, DateTime StartedAt,
    CapturePackageBinding? Package, string? AuthorityHold);

public sealed record VerifiedCaptureCandidate(CaptureCandidate Source, string ContextIssuer, string PayloadSha256,
    string GatewayReceivedAtUtc, string OutputSha256);

public sealed record CaptureParseDecision(string Status, string Code, VerifiedCaptureCandidate? Candidate)
{
    public static CaptureParseDecision Hold(string code, VerifiedCaptureCandidate? candidate = null) =>
        new("HELD", code, candidate);

    public static CaptureParseDecision Retry(string code) => new("RETRY", code, null);

    public static CaptureParseDecision Draft(VerifiedCaptureCandidate candidate) => new("PARSED", "AWAITING_POLICY", candidate);
}
