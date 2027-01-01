using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.Ownership;

[Flags]
public enum RecoveryCapability
{
    None = 0,
    Request = 1,
    IndependentlyApprove = 2,
    ImportToQuarantine = 4
}

/// <summary>Constructed from authenticated host identity and server-side grants.</summary>
public sealed record RecoveryActor(Guid SubjectId, Guid TenantId, Guid FacilityId, RecoveryCapability Capabilities);

public sealed record HistoricalLane(Guid TenantId, Guid FacilityId, Guid GatewayId, Guid AssignmentId, Guid DeviceId, long Generation,
    string ProfileLockSha256, string OriginalSignedAssignmentSha256)
{
    internal bool IsValid() => TenantId != Guid.Empty && FacilityId != Guid.Empty && GatewayId != Guid.Empty &&
        AssignmentId != Guid.Empty && DeviceId != Guid.Empty && Generation > 0 && WireJson.IsDigest(ProfileLockSha256) &&
        WireJson.IsDigest(OriginalSignedAssignmentSha256);
}

public sealed record RecoveryPlan(Guid CaseId, HistoricalLane Lane, long FirstSequence, long LastSequence,
    Guid ImporterSubjectId, string RecipientKeyId, string RecipientPublicKeySha256, string IsolationEvidenceSha256,
    DateTimeOffset ExpiresAtUtc, string Reason)
{
    internal bool IsValid(DateTimeOffset now) => CaseId != Guid.Empty && Lane is { } && Lane.IsValid() &&
        FirstSequence > 0 && LastSequence >= FirstSequence && ImporterSubjectId != Guid.Empty &&
        PortableHistoricalArchive.ValidKeyId(RecipientKeyId) && WireJson.IsDigest(RecipientPublicKeySha256) &&
        WireJson.IsDigest(IsolationEvidenceSha256) && ExpiresAtUtc.Offset == TimeSpan.Zero &&
        ExpiresAtUtc > now && ExpiresAtUtc - now <= TimeSpan.FromDays(7) &&
        Reason is { Length: > 0 and <= 512 } && !string.IsNullOrWhiteSpace(Reason) && !Reason.Any(char.IsControl);
}

public sealed record ApproveRecovery(Guid CaseId, int ExpectedVersion, Guid ApprovalId);

public sealed record HistoricalRecord(byte[] OriginalEnvelopeBytes, Guid? PriorReceiptId);

public sealed record HistoricalExportKey(HistoricalLane Lane, OwnershipAuthority Authority,
    SignedOwnershipDocument OriginalAssignment, OwnershipAuthority OriginalAssignmentAuthority,
    DateTimeOffset VerifiedAssignmentAtUtc);

public sealed record HistoricalExportEntry(Guid RawId, long Sequence, string EnvelopeSha256, string PayloadSha256,
    Guid? PriorReceiptId);

public sealed record HistoricalExportManifest(string SchemaVersion, Guid ExportId, Guid CaseId, Guid ApprovalId,
    HistoricalLane Lane, string RecipientKeyId, string RecipientPublicKeySha256,
    DateTimeOffset CreatedAtUtc, DateTimeOffset ExpiresAtUtc, string CiphertextSha256, int CiphertextLength,
    HistoricalExportEntry[] Records);

public sealed record HistoricalExport(SignedOwnershipDocument SignedManifest, string Ciphertext);

public sealed record HistoricalReceipt(Guid ReceiptId, Guid CaseId, Guid ExportId, Guid RawId, long OriginalSequence,
    string Status, Guid? PriorReceiptId);

/// <summary>Verified against immutable existing ingress evidence by the host's scoped repository.</summary>
public sealed record PriorIngressEvidence(HistoricalLane Lane, long Sequence, string CanonicalEnvelopeSha256,
    Guid ReceiptId);
