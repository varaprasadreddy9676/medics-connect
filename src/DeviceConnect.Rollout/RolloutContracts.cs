using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using DeviceConnect.Contracts;

namespace DeviceConnect.Rollout;

public sealed record RolloutScope(Guid TenantId, Guid FacilityId, Guid HostId, Guid DeviceId)
{
    internal bool Valid => TenantId != Guid.Empty && FacilityId != Guid.Empty && HostId != Guid.Empty && DeviceId != Guid.Empty;
}

public sealed record ExactPluginLock(string PackageId, string PackageVersion, string Role, string HostOs, string Architecture,
    int SdkMajor, int SdkMinor, string PublisherCertificateSha256, string ArchiveSha256, string ManifestSha256,
    string ProfileLockSha256, string DependencyLockSha256)
{
    public string ComputeSha256() => WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(this, WireJson.Options));

    internal bool Valid =>
        PackageId is { Length: >= 1 and <= 64 } && PackageId.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '.') &&
        PackageVersion is { Length: <= 32 } && Version.TryParse(PackageVersion, out var version) &&
        version.Build >= 0 && version.Revision < 0 && version.ToString(3) == PackageVersion &&
        Role is "parser" or "transport" or "destination" or "profile" &&
        HostOs is "linux" or "windows" && Architecture is "x64" or "arm64" or "x86" &&
        SdkMajor > 0 && SdkMinor >= 0 && WireJson.IsDigest(PublisherCertificateSha256) && WireJson.IsDigest(ArchiveSha256) &&
        WireJson.IsDigest(ManifestSha256) && WireJson.IsDigest(ProfileLockSha256) && WireJson.IsDigest(DependencyLockSha256);
}

public enum RolloutRing { Canary = 1, Stable = 2 }
public enum RolloutPhase
{
    StagePending = 1, Staged, DrainPending, Drained, ApplyPending, HealthPending, Healthy, QuarantinePending, Quarantined, Cancelled
}
public enum RolloutActionKind { Stage = 1, DrainOwner, Apply, VerifyHealth, Quarantine }
public enum RolloutFact { BaselineObserved = 1, StageVerified, DrainObserved, Applied, HealthVerified, HealthFailed, QuarantineVerified }
public enum RolloutDecision { RequestDrain = 1, PermitActivation, Cancel, Quarantine, Reconcile, RefreshHealth }
public enum RolloutRight { Read = 1, RegisterBaseline, Plan, Drain, Activate, Stop, Observe, CheckAcquisition }
public enum RolloutAdmission { Active = 1, Paused, Quarantined }
public enum RolloutResultCode
{
    Recorded = 1, ExactReplay, Forbidden, ScopeUnavailable, InvalidRequest, Conflict, StaleRevision, TrustRefused,
    CampaignBlocked, InvalidPhase, HostEvidenceRefused, ActionExpired,
}

public sealed record RolloutPlan(Guid OperationId, Guid CampaignId, RolloutRing Ring, [property: JsonConverter(typeof(RolloutGenerationJsonConverter))] long ExpectedFenceGeneration,
    ExactPluginLock DesiredLock, Guid? RollbackOf = null);

public sealed record RolloutMutation(Guid EventId, int ExpectedRevision, RolloutDecision Decision);

public sealed record RolloutPolicy(Guid CampaignId, string DesiredLockSha256, DateTimeOffset StartsAtUtc, DateTimeOffset ExpiresAtUtc,
    int MaximumCanaries, int RequiredHealthyCanaries, int MaximumConcurrentCutovers, int FailureBudget)
{
    internal bool Valid(Guid id, string digest, DateTimeOffset now) =>
        CampaignId == id && DesiredLockSha256 == digest && StartsAtUtc.Offset == TimeSpan.Zero && ExpiresAtUtc.Offset == TimeSpan.Zero &&
        StartsAtUtc <= now && now < ExpiresAtUtc && ExpiresAtUtc - StartsAtUtc <= TimeSpan.FromDays(7) &&
        MaximumCanaries is >= 1 and <= 20 && RequiredHealthyCanaries >= 1 && RequiredHealthyCanaries <= MaximumCanaries &&
        MaximumConcurrentCutovers is >= 1 and <= 20 && FailureBudget >= 0 && FailureBudget <= MaximumCanaries;
}

public sealed record RolloutTrust(string ExactLockSha256, [property: JsonConverter(typeof(RolloutGenerationJsonConverter))] long Epoch, string VerificationSha256, DateTimeOffset ExpiresAtUtc,
    bool PublisherApproved, bool ProfileApproved, bool DependenciesVerified, bool CompatibleHost, bool CapabilityGranted)
{
    internal bool Valid(string digest, DateTimeOffset now) =>
        ExactLockSha256 == digest && Epoch > 0 && WireJson.IsDigest(VerificationSha256) && ExpiresAtUtc.Offset == TimeSpan.Zero &&
        ExpiresAtUtc > now && ExpiresAtUtc - now <= TimeSpan.FromMinutes(15) && PublisherApproved && ProfileApproved &&
        DependenciesVerified && CompatibleHost && CapabilityGranted;
}

public sealed record RolloutHostObservation(Guid EvidenceId, RolloutScope Scope, Guid OperationId, Guid ActionId,
    int ExpectedRevision, RolloutFact Fact, string LockSha256, [property: JsonConverter(typeof(RolloutGenerationJsonConverter))] long Generation, Guid SessionId, [property: JsonConverter(typeof(RolloutGenerationJsonConverter))] long TrustEpoch,
    string ObservationSha256, DateTimeOffset ObservedAtUtc);

public sealed record RolloutHostAction(Guid ActionId, Guid OperationId, RolloutScope Scope, int ExpectedRevision,
    RolloutActionKind Kind, ExactPluginLock ExactLock, string LockSha256, [property: JsonConverter(typeof(RolloutGenerationJsonConverter))] long Generation, Guid PriorSessionId, Guid ExpectedSessionId, [property: JsonConverter(typeof(RolloutGenerationJsonConverter))] long TrustEpoch,
    string? TrustEvidenceSha256, string? PrerequisiteObservationSha256, DateTimeOffset IssuedAtUtc, DateTimeOffset ExpiresAtUtc);

public sealed record RolloutLane(RolloutScope Scope, [property: JsonConverter(typeof(RolloutGenerationJsonConverter))] long FenceGeneration, [property: JsonConverter(typeof(RolloutGenerationJsonConverter))] long ObservedGeneration, ExactPluginLock ObservedLock,
    Guid ObservedSessionId, RolloutAdmission Admission, Guid? ActiveOperationId, Guid? LastQuarantineOperationId = null);

public sealed record RolloutOperation(RolloutScope Scope, RolloutPlan Plan, int Revision, [property: JsonConverter(typeof(RolloutGenerationJsonConverter))] long Generation, RolloutPhase Phase,
    ExactPluginLock PreviousLock, [property: JsonConverter(typeof(RolloutGenerationJsonConverter))] long PreviousGeneration, Guid PreviousSessionId, Guid AppliedSessionId,
    RolloutHostAction? Action, string? LastObservationSha256, DateTimeOffset? LastObservedAtUtc, string? HoldCode);

public sealed record RolloutResult(RolloutResultCode Code, RolloutOperation? Operation = null);

public interface IRolloutAuthority
{
    // The adapter verifies the authenticated actor's exact scoped permission. Do not store credentials in the coordinator.
    Guid? Authorize(ReadOnlyMemory<byte> credential, RolloutScope scope, RolloutRight right, DateTimeOffset now);

    // The adapter returns current signed approval, verified exact artifacts/compatibility, and scoped capability evidence.
    RolloutTrust? ReadTrust(RolloutScope scope, ExactPluginLock exactLock, DateTimeOffset now);
    RolloutPolicy? ReadPolicy(RolloutScope scope, Guid campaignId, DateTimeOffset now);

    // Authenticate the exact bounded host attestation against the enrolled host, facility, and current signing grant.
    RolloutHostObservation? VerifyHostObservation(RolloutScope scope, ReadOnlyMemory<byte> exactProof, DateTimeOffset now);
}


internal sealed class RolloutGenerationJsonConverter : JsonConverter<long>
{
    public RolloutGenerationJsonConverter() { }

    public override long Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String)
            throw new JsonException("Rollout generations require canonical decimal strings.");
        var text = reader.GetString();
        if (text == "0")
            return 0;
        if (!WireJson.IsLaneInteger(text))
            throw new JsonException("The rollout generation is invalid.");
        return long.Parse(text!, NumberStyles.None, CultureInfo.InvariantCulture);
    }

    public override void Write(Utf8JsonWriter writer, long value, JsonSerializerOptions options)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(value);
        writer.WriteStringValue(value.ToString(CultureInfo.InvariantCulture));
    }
}
