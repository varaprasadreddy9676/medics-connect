using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.Ownership;

public sealed record OwnershipScope(Guid TenantId, Guid FacilityId, Guid GatewayId, Guid DeviceId,
    string PhysicalFingerprint, string GatewayCertificateSha256)
{
    internal bool IsValid() =>
        TenantId != Guid.Empty && FacilityId != Guid.Empty && GatewayId != Guid.Empty && DeviceId != Guid.Empty &&
        WireJson.IsDigest(PhysicalFingerprint) && WireJson.IsDigest(GatewayCertificateSha256);
}

[Flags]
public enum AcquisitionCapability
{
    None = 0,
    PassiveReceive = 1,
    DurableFrameAcknowledgement = 2,
    ActiveCaptureCommand = 4
}

public sealed record OwnershipGrant(string SchemaVersion, Guid GrantId, OwnershipScope Scope,
    Guid AssignmentId, long Generation, string ProfileLockSha256, long TrustEpoch,
    DateTimeOffset ActivatesAtUtc, DateTimeOffset ExpiresAtUtc, int OfflineReceiveSeconds,
    AcquisitionCapability Capabilities, bool OfflineDurableAcknowledgements, bool SyntheticOnly)
{
    internal bool IsValid() =>
        SchemaVersion == "2.0" && GrantId != Guid.Empty && Scope is { } && Scope.IsValid() &&
        AssignmentId != Guid.Empty && Generation > 0 && WireJson.IsDigest(ProfileLockSha256) && TrustEpoch > 0 &&
        ActivatesAtUtc.Offset == TimeSpan.Zero && ExpiresAtUtc.Offset == TimeSpan.Zero &&
        ExpiresAtUtc > ActivatesAtUtc && ExpiresAtUtc - ActivatesAtUtc <= TimeSpan.FromDays(7) &&
        OfflineReceiveSeconds is >= 0 and <= 259200 &&
        Capabilities.HasFlag(AcquisitionCapability.PassiveReceive) &&
        (Capabilities & ~(AcquisitionCapability.PassiveReceive | AcquisitionCapability.DurableFrameAcknowledgement |
            AcquisitionCapability.ActiveCaptureCommand)) == AcquisitionCapability.None &&
        (!OfflineDurableAcknowledgements || (OfflineReceiveSeconds > 0 &&
            Capabilities.HasFlag(AcquisitionCapability.DurableFrameAcknowledgement)));
}

public sealed record OwnershipFreshnessProof(string SchemaVersion, Guid ChallengeId, Guid GatewayId,
    string GrantSha256, long TrustEpoch, DateTimeOffset TrustedUtc, DateTimeOffset TrustExpiresAtUtc, bool Active);

public sealed record SignedOwnershipDocument(byte[] Content, byte[] DetachedCms);

public enum OwnershipAuthorityRole
{
    Assignment,
    Freshness,
    HistoricalExport,
    RecoveryPolicy,
    CaptureCommand
}

public enum PhysicalAssurance
{
    Unverified,
    SyntheticExclusive,
    ExclusiveDeviceSession
}

public sealed record PhysicalObservation(Guid SessionId, string Fingerprint, PhysicalAssurance Assurance, bool Connected);

public interface IPhysicalOwnershipSession : IDisposable
{
    PhysicalObservation Observe();
}

public enum AcquisitionOperation
{
    Receive,
    AcknowledgeDurableFrame,
    ActiveCaptureCommand
}

public sealed record DurableCaptureCommit(Guid RawId, Guid AssignmentId, long Generation, Guid PhysicalSessionId);

public sealed record OwnershipPermit(bool Allowed, string Reason)
{
    internal static OwnershipPermit Allow() => new(true, "AUTHORIZED");
    internal static OwnershipPermit Hold(string reason) => new(false, reason);
}

public sealed class OwnershipRefusedException(string code) : InvalidOperationException(code)
{
    public string Code { get; } = code;
}
