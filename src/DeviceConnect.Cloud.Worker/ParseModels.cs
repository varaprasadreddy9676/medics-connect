namespace DeviceConnect.Cloud.Worker;

public readonly record struct WorkerScope(Guid TenantId, Guid FacilityId);

public sealed record ApprovedParser(string PluginId, string PackageVersion, string ManifestSha256,
    string ParserPackageSha256, string MappingVersion, string ContextIssuer, bool Revoked);

public sealed record ParseLease(WorkerScope Scope, Guid RawId, Guid AssignmentId, long Generation, Guid AttemptId,
    int AttemptNumber, int FailedAttempts, DateTime StartedAt, string ProfileLock, string Envelope, byte[] Payload,
    ApprovedParser? Parser);

public sealed record SourceEvidence(string MessageId, string PayloadSha256);

public sealed record Candidate(string ContextIssuer, string ContextIdentifier, string SourceMessageId,
    string SourceStatus, string RightValue, string LeftValue, string OutputSha256);

public sealed record ParseOutcome(string Status, string Code, Candidate? Candidate, SourceEvidence? Source)
{
    public static ParseOutcome Hold(string code, SourceEvidence? source = null, Candidate? candidate = null) =>
        new("HELD", code, candidate, source);

    public static ParseOutcome Retry(string code, SourceEvidence? source = null) =>
        new("RETRY", code, null, source);

    public static ParseOutcome Draft(Candidate candidate, SourceEvidence source) =>
        new("PARSED", "AWAITING_REVIEW", candidate, source);
}
