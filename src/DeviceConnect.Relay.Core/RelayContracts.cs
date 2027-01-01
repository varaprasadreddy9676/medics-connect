using System.Globalization;
using System.Text.Json;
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

internal static class RelayWire
{
    internal const int MaxPage = 100;
    internal const int MaxPageBytes = 131_072;
    internal const int MaxRepresentationBytes = 65_536;
    internal const int MaxApplicationEvidenceBytes = 8192;
    internal const string EventType = "CAPTURE_RESULT_ELIGIBLE";

    internal static bool Cursor(string? value, out long parsed)
    {
        parsed = 0;
        return value == "0" || (WireJson.IsLaneInteger(value) &&
            long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed));
    }

    internal static string Cursor(long value) => value.ToString(CultureInfo.InvariantCulture);

    internal static bool IsBound(CanonicalCaptureEventV2 item, RelayRouteBinding scope) =>
        item.SchemaVersion == "2.0" && item.EventId != Guid.Empty && item.ResultId != Guid.Empty &&
        item.DestinationId == scope.DestinationId && item.Revision == 1 && item.EventType == EventType &&
        WireJson.IsUtc(item.CreatedAtUtc) && WireJson.IsDigest(item.RepresentationSha256) &&
        item.ResourcePath == FormattableString.Invariant($"/api/v2/results/{item.ResultId:D}/revisions/{item.Revision}");

    internal static bool IsRevision(CanonicalCaptureEventV2 item, byte[]? body)
    {
        if (body is not { Length: >= 1 and <= MaxRepresentationBytes } || WireJson.Sha256(body) != item.RepresentationSha256)
            return false;
        var typed = JsonSerializer.Deserialize<CanonicalCaptureV2>(body, WireJson.Options);
        return typed is { SchemaVersion: "2.0", Context: not null, Panel: not null, Source: not null,
            RecordType: "SYNTHETIC_CAPTURE", Decision: { Disposition: "TECHNICALLY_ELIGIBLE" } } && typed.ResultId == item.ResultId && typed.Revision == item.Revision;
    }

    internal static bool IsSafeRef(string? value) => value is { Length: >= 1 and <= 128 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.' or '/' or ':');
}
