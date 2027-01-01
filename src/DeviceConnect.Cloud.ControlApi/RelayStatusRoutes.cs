using System.Globalization;
using DeviceConnect.Contracts;

internal static partial class ControlRoutes
{
    private static void MapRelayStatus(RouteGroupBuilder routes)
    {
        routes.MapGet("/v2/relay/routes/{id}/events", (HttpContext http, ReviewStore store, string id,
            string? after, int? limit, CancellationToken ct) =>
        {
            if ((after is not null && !WireJson.IsLaneInteger(after)) || limit is < 1 or > 100)
                return Task.FromResult(Format(http, Reply.Error(400, "INVALID_CURSOR")));
            return WithId(http, id, route => Run(http, store, "relay:read", "HUMAN",
                (tx, principal) => ReviewStore.RelayEventsAsync(tx, principal, route,
                    after is null ? 0 : long.Parse(after, CultureInfo.InvariantCulture), limit ?? 30, ct), ct));
        });
    }
}
