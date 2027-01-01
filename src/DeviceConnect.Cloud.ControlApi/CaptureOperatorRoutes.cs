internal static partial class ControlRoutes
{
    private static void MapCaptureOperatorCommands(RouteGroupBuilder scoped)
    {
        scoped.MapGet("/v2/capture-commands/{id}", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
            WithId(http, id, commandId => Run(http, store, "capture:request", "HUMAN",
                (tx, principal) => ReviewStore.ReadCaptureOperatorCommandAsync(tx, principal, commandId, ct), ct)));
        scoped.MapGet("/v2/capture-commands/{id}/result", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
            WithId(http, id, commandId => Run(http, store, "capture:request", "HUMAN",
                (tx, principal) => ReviewStore.ReadCaptureOperatorResultAsync(tx, principal, commandId, ct), ct)));
        scoped.MapPost("/v2/capture-commands/{id}/cancel", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
            WithId(http, id, commandId => Write<CancelOperatorCapture>(http, store, "capture:request", "HUMAN", true,
                body => body.SchemaVersion == "2.0" && body.ExpectedVersion > 0,
                (tx, principal, body, key) => ReviewStore.CancelCaptureOperatorCommandAsync(tx, principal, commandId, body, key, ct), ct)));
    }
}

internal sealed record CancelOperatorCapture(string SchemaVersion, int ExpectedVersion);
