using System.Globalization;
using DeviceConnect.Contracts;

internal static partial class ControlRoutes
{
    private static void MapCanonicalCapture(RouteGroupBuilder scoped)
    {
        scoped.MapGet("/v2/results/{id}/revisions/{revision:int}", (HttpContext http, ReviewStore store,
            string id, int revision, CancellationToken ct) =>
            WithId(http, id, result => Run(http, store, "results:read", "DESTINATION_CLIENT",
                (tx, p) => ReviewStore.ReadCanonicalCaptureAsync(tx, p, result, revision, ct), ct)));

        scoped.MapGet("/v2/result-feed", (HttpContext http, ReviewStore store, int? limit, CancellationToken ct) =>
        {
            var after = http.Request.Query["after"];
            if (limit is < 1 or > 100 || http.Request.Query["limit"].Count > 1 ||
                after.Count > 1 || (after.Count == 1 && after[0] != "0" && !WireJson.IsLaneInteger(after[0])))
                return Task.FromResult(Format(http, Reply.Error(400, "INVALID_CURSOR")));

            var position = after.Count == 0 ? 0 : long.Parse(after[0]!, NumberStyles.None, CultureInfo.InvariantCulture);
            return Run(http, store, "results:read", "DESTINATION_CLIENT",
                (tx, p) => ReviewStore.ReadCaptureFeedAsync(tx, p, position, limit ?? 50, ct), ct);
        });
    }
}
