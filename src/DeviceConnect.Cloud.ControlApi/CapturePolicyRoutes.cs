using DeviceConnect.Contracts;

internal static partial class ControlRoutes
{
    private static void MapCapturePolicy(RouteGroupBuilder scoped)
    {
        var capture = scoped.MapGroup("/v2/capture-review-items");
        capture.MapGet("", (HttpContext http, ReviewStore store, string? cursor, int? limit, CancellationToken ct) =>
        {
            if ((cursor is not null && !WireJson.IsId(cursor)) || limit is < 1 or > 50)
                return Task.FromResult(Format(http, Reply.Error(400, "INVALID_CURSOR")));
            return Run(http, store, "technical:review", "HUMAN",
                (tx, p) => ReviewStore.CaptureReviewPageAsync(tx, p,
                    cursor is null ? Guid.Empty : Guid.Parse(cursor), limit ?? 25, ct), ct);
        });
        capture.MapGet("/{id}", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
            WithId(http, id, raw => Run(http, store, "technical:review", "HUMAN",
                (tx, p) => ReviewStore.CapturePolicyDetailAsync(tx, p, raw, ct), ct)));
        capture.MapPost("/{id}/evaluate", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
            WithId(http, id, raw => Write<CaptureEvaluationRequest>(http, store, "technical:review", "HUMAN", true,
                _ => true, (tx, p, _, key) => ReviewStore.EvaluateCaptureAsync(tx, p, raw, key, null, ct), ct)));
        capture.MapPost("/{id}/decision", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
            WithId(http, id, raw => Write<CaptureDecisionRequest>(http, store, "technical:approve", "HUMAN", true,
                request => request.IsValid(), (tx, p, request, key) =>
                    ReviewStore.EvaluateCaptureAsync(tx, p, raw, key, request, ct), ct)));
    }
}

internal sealed record CaptureEvaluationRequest;

internal sealed record CaptureDecisionRequest(string EvaluationId, bool Approve, string ReasonCode)
{
    internal bool IsValid() => WireJson.IsId(EvaluationId) && ReasonCode is { Length: > 0 and <= 64 } &&
        ReasonCode[0] is >= 'A' and <= 'Z' &&
        ReasonCode.All(c => c is >= 'A' and <= 'Z' or >= '0' and <= '9' or '_');
}
