using System.Globalization;
using DeviceConnect.Contracts;

namespace DeviceConnect.Relay.Core;

public sealed record RelayRouteBinding(Guid TenantId, Guid FacilityId, Guid RelayId, Guid RouteId, Guid DestinationId,
    int Version)
{
    internal bool IsValid() => TenantId != Guid.Empty && FacilityId != Guid.Empty && RelayId != Guid.Empty &&
        RouteId != Guid.Empty && DestinationId != Guid.Empty && Version > 0;
}

public sealed record RelayFetchedRevision(Guid EventId, byte[] ExactBody);

public sealed record RelayDurableHandoffV2(string SchemaVersion, RelayRouteBinding Binding, Guid HandoffId, Guid EventId,
    Guid ResultId, int Revision, string Cursor, string EventSha256, string RepresentationSha256, string StoredAtUtc)
{
    public RelayHandoffRequestV2 ToRequest() => new(SchemaVersion, HandoffId, ResultId, Revision, RepresentationSha256, Cursor);
}

public enum RelayFeedDisposition { Committed, ExactReplay, ScopeForbidden, InvalidPage, CursorGap, IdentityConflict, StorageUnavailable }

public sealed record RelayFeedCommit(RelayFeedDisposition Disposition, string CommittedCursor,
    IReadOnlyList<RelayDurableHandoffV2> Handoffs);

public sealed record RelaySendClaim(Guid EventId, Guid AttemptId, string IdempotencyKey, Guid ResultId, int Revision,
    DateTimeOffset ExpiresAtUtc);

public sealed record RelaySendIntent(RelaySendClaim Claim, CanonicalCaptureEventV2 OriginalEvent, byte[] OriginalEventJson,
    byte[] Representation);

public sealed record RelayApplicationEvidenceV2(string SchemaVersion, RelayRouteBinding Binding, Guid EventId, Guid ResultId,
    int Revision, Guid AttemptId, string IdempotencyKey, Guid ApplicationReceiptId, string Outcome, string ExternalCommitRef,
    string ObservedAtUtc, string RepresentationSha256);

public sealed record RelayApplicationNotice(RelayApplicationEvidenceV2 Evidence, string AuthenticatedEvidenceSha256,
    byte[] ExactAuthenticatedEvidence);

public sealed record RelayCloudApplicationAcceptanceV2(string SchemaVersion, RelayRouteBinding Binding, Guid EventId,
    Guid ApplicationReceiptId, Guid CloudAcceptanceId, string AuthenticatedEvidenceSha256, string CloudAcceptedAtUtc);

public interface IRelayApplicationEvidenceVerifier
{
    // Verify against the independently approved target and decode the exact evidence it authenticated.
    RelayApplicationEvidenceV2? Verify(RelayRouteBinding binding, ReadOnlyMemory<byte> exactEvidence);
}

public enum RelayEventState
{
    InboxDurable, Ready, Claimed, SendIntentRecorded, TransportAccepted, Uncertain, ApplicationConfirmed,
    ApplicationRejected, RetryExhausted,
}

public sealed record RelayEventStatus(RelayEventState State, int Attempts, string? ReasonCode);

public sealed record RelayReconciliationWork(RelaySendClaim PriorAttempt, RelayEventState State, string? ReasonCode);

public sealed record RelayPendingDelivery(string Cursor, Guid EventId, Guid ResultId, int Revision,
    string RepresentationSha256, Guid HandoffId, Guid? AttemptId, RelayEventState State,
    bool CloudHandoffRecorded, bool AwaitingCloudAcknowledgement,
    Guid? ApplicationReceiptId, string? ApplicationEvidenceSha256);

public sealed record RelayPendingInspection(string SchemaVersion, RelayRouteBinding Binding,
    string JournalCursor, RelayPendingDelivery[] Items, string NextCursor, bool HasMore);

internal static class RelayWire
{
    internal const int MaxPage = 100;
    internal const int MaxPageBytes = 131_072;
    internal const int MaxApplicationEvidenceBytes = 8192;

    internal static bool Cursor(string? value, out long parsed)
    {
        parsed = 0;
        return value == "0" || (WireJson.IsLaneInteger(value) &&
            long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed));
    }

    internal static string Cursor(long value) => value.ToString(CultureInfo.InvariantCulture);

    internal static bool IsSafeRef(string? value) => value is { Length: >= 1 and <= 128 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.' or '/' or ':');
}
