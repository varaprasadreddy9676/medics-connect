using System.Net.Http.Headers;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Receipts;

internal static class RelayApplicationRoutes
{
    internal static void MapRelayApplicationReceipts(this RouteGroupBuilder routes, Func<HttpContext, string> fingerprint)
    {
        routes.MapPost("/events/{eventId}/application-receipt", async (HttpContext http, RelayStore store,
            string routeId, string eventId, CancellationToken ct) =>
        {
            if (!WireJson.IsId(routeId) || !WireJson.IsId(eventId))
                return RelayStore.Problem(404, "RELAY_EVENT_UNAVAILABLE");
            if (!MediaTypeHeaderValue.TryParse(http.Request.ContentType, out var type) ||
                !string.Equals(type.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
                (type.CharSet is not null && !string.Equals(type.CharSet, "utf-8", StringComparison.OrdinalIgnoreCase)) ||
                http.Request.Headers.ContainsKey("Content-Encoding"))
                return RelayStore.Problem(415, "RELAY_INVALID_MEDIA_TYPE");
            if (http.Connection.ClientCertificate is not { } relay)
                return RelayStore.Problem(404, "RELAY_ROUTE_UNAVAILABLE");

            var body = new byte[RelayTargetReceiptSubmissionV2.MaxEnvelopeBytes + 1];
            var length = await http.Request.Body.ReadAtLeastAsync(body, body.Length, false, ct);
            if (length == body.Length)
                return RelayStore.Problem(413, "RELAY_INVALID_APPLICATION_RECEIPT");
            var submission = RelayTargetReceiptSubmissionV2.Decode(body.AsSpan(0, length));
            return submission is null
                ? RelayStore.Problem(400, "RELAY_INVALID_APPLICATION_RECEIPT")
                : await store.ApplicationReceiptAsync(fingerprint(http), RelayTargetProof.PublicKeySha256(relay),
                    http.Features.Get<RelayGrantExpectation>()!, Guid.Parse(routeId), Guid.Parse(eventId), submission, ct);
        });
    }
}
