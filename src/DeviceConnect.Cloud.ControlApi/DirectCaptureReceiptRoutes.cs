using System.Net.Http.Headers;
using DeviceConnect.Contracts;

internal static partial class ControlRoutes
{
    private static void MapDirectCaptureReceipts(RouteGroupBuilder api)
    {
        api.MapGet("/v2/direct-capture/routes/{routeId}/events/{eventId}",
            (HttpContext http, ReviewStore store, string routeId, string eventId, CancellationToken ct) =>
                WithId(http, routeId, route => WithId(http, eventId, id =>
                    Run(http, store, "delivery:read", "HUMAN",
                        (tx, principal) => ReviewStore.DirectCaptureDeliveryAsync(tx, principal, route, id, ct), ct))));

        api.MapPost("/v2/direct-capture/routes/{routeId}/events/{eventId}/reconciliations",
            (HttpContext http, ReviewStore store, string routeId, string eventId, CancellationToken ct) =>
                WithId(http, routeId, route => WithId(http, eventId, id =>
                    Write<DirectReconciliationRequest>(http, store, "delivery:reconcile", "HUMAN", true,
                        request => request.IsValid(), (tx, principal, request, key) =>
                            ReviewStore.RecordDirectReconciliationAsync(tx, principal, route, id, request, key, ct), ct))));

        api.MapGet("/v2/direct-capture/routes/{routeId}/events/{eventId}/reconciliations/{caseId}",
            (HttpContext http, ReviewStore store, string routeId, string eventId, string caseId, CancellationToken ct) =>
                WithId(http, routeId, route => WithId(http, eventId, id => WithId(http, caseId, reconciliation =>
                    Run(http, store, "delivery:reconcile", "HUMAN", (tx, principal) =>
                        ReviewStore.ReadDirectReconciliationAsync(tx, principal, route, id, reconciliation, ct), ct)))));

        api.MapPost("/v2/direct-capture/events/{eventId}/application-receipt",
            (HttpContext http, ReviewStore store, string eventId, CancellationToken ct) =>
                WithId(http, eventId, id => ReadDirectCaptureReceiptAsync(http, store, id, ct)));
    }

    private static async Task<IResult> ReadDirectCaptureReceiptAsync(HttpContext http, ReviewStore store, Guid eventId,
        CancellationToken ct)
    {
        if (!MediaTypeHeaderValue.TryParse(http.Request.ContentType, out var media) ||
            !string.Equals(media.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            (media.CharSet is not null && !string.Equals(media.CharSet, "utf-8", StringComparison.OrdinalIgnoreCase)) ||
            http.Request.Headers.ContainsKey("Content-Encoding"))
            return Format(http, Reply.Error(415, "MEDIA_TYPE_NOT_SUPPORTED"));
        if (http.Request.ContentLength is not { } size || size < 1 || size > RelayTargetReceiptSubmissionV2.MaxEnvelopeBytes)
            return Format(http, Reply.Error(400, "INVALID_REQUEST"));

        var proof = new byte[size];
        try
        {
            await http.Request.Body.ReadExactlyAsync(proof, ct);
        }
        catch (EndOfStreamException)
        {
            return Format(http, Reply.Error(400, "INVALID_REQUEST"));
        }
        return await Run(http, store, "receipts:write", "DESTINATION_CLIENT",
            (tx, principal) => ReviewStore.RecordDirectCaptureReceiptAsync(tx, principal, eventId, proof, ct), ct);
    }
}

internal sealed record DirectReconciliationRequest(string SchemaVersion, Guid CaseId, string Action,
    string ExpectedState, string ExpectedRepresentationSha256, string SiteEvidenceSha256,
    Guid? ExpectedApplicationReceiptId = null)
{
    internal bool IsValid() => SchemaVersion == "2.0" && CaseId != Guid.Empty &&
        WireJson.IsDigest(ExpectedRepresentationSha256) && WireJson.IsDigest(SiteEvidenceSha256) &&
        Action switch
        {
            "UNCERTAIN_REVIEWED" => ExpectedState == "UNCERTAIN" && ExpectedApplicationReceiptId is null,
            "HIS_CORRECTION_RECORDED" or "HIS_WITHDRAWAL_RECORDED" => ExpectedState == "APPLICATION_CONFIRMED" &&
                ExpectedApplicationReceiptId is { } receipt && receipt != Guid.Empty,
            _ => false
        };
}
