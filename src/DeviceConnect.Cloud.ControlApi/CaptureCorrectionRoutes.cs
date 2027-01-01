using DeviceConnect.Contracts;

internal static partial class ControlRoutes
{
    private static void MapCaptureCorrectionAssertions(RouteGroupBuilder scoped)
    {
        scoped.MapPost("/v2/capture-correction-assertions",
            (HttpContext http, ReviewStore store, CancellationToken ct) =>
                Write<CaptureCorrectionAssertion>(http, store, "capture:assert-correction", "CONTEXT_CLIENT", true,
                    request => request.IsValid(),
                    (tx, principal, request, key) => ReviewStore.AssertCaptureCorrectionAsync(tx, principal, request, key, ct), ct));
    }

    private static void MapCaptureCorrectionPublication(RouteGroupBuilder scoped)
    {
        scoped.MapPost("/v2/capture-correction-assertions/{id}/approve",
            (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
                WithId(http, id, assertionId => Write<CaptureCorrectionApproval>(http, store, "technical:approve", "HUMAN", true,
                    request => request.IsValid(), (tx, principal, request, key) =>
                        ReviewStore.ApproveCaptureCorrectionAsync(tx, principal, assertionId, request, key, ct), ct)));
    }
}

internal sealed record CaptureCorrectionApproval(string ExpectedAssertionSha256, string Reason)
{
    internal bool IsValid() => WireJson.IsDigest(ExpectedAssertionSha256) && Reason is { Length: > 0 and <= 512 } &&
        !string.IsNullOrWhiteSpace(Reason) && Reason.All(c => !char.IsControl(c));
}

internal sealed record CaptureCorrectionAssertion(string SchemaVersion, string Issuer, string ContextId,
    string IssuanceId, int ContextVersion, string CorrelationSha256, string RawId, string AttemptId,
    string PayloadSha256, string CandidateSha256, string SourceEvidenceSha256, CaptureCorrectionPredecessor Predecessor)
{
    internal bool IsValid() => SchemaVersion == "2.0" && Issuer is { Length: > 0 and <= 256 } &&
        Uri.TryCreate(Issuer, UriKind.Absolute, out _) &&
        WireJson.IsId(ContextId) && WireJson.IsId(IssuanceId) && ContextVersion > 0 &&
        WireJson.IsDigest(CorrelationSha256) && WireJson.IsId(RawId) && WireJson.IsId(AttemptId) &&
        WireJson.IsDigest(PayloadSha256) && WireJson.IsDigest(CandidateSha256) &&
        WireJson.IsDigest(SourceEvidenceSha256) && Predecessor is { } prior && prior.IsValid();
}

internal sealed record CaptureCorrectionPredecessor(string RouteId, string DestinationId, string EventId,
    string ResultId, int Revision, string RepresentationSha256, string HandoffId, string ApplicationReceiptId,
    string CloudAcceptanceId, string ApplicationEvidenceSha256)
{
    internal bool IsValid() => WireJson.IsId(RouteId) && WireJson.IsId(DestinationId) && WireJson.IsId(EventId) &&
        WireJson.IsId(ResultId) && Revision == 1 && WireJson.IsDigest(RepresentationSha256) &&
        WireJson.IsId(HandoffId) && WireJson.IsId(ApplicationReceiptId) && WireJson.IsId(CloudAcceptanceId) &&
        WireJson.IsDigest(ApplicationEvidenceSha256);
}
