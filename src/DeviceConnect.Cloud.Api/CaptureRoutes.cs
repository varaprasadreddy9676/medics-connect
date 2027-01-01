using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Infrastructure.Postgres;
using Npgsql;

internal static class CaptureRoutes
{
    internal static void MapCaptureEdge(this WebApplication app)
    {
        var edge = app.MapGroup("/api/v2/edge/capture");
        edge.AddEndpointFilter(async (context, next) =>
        {
            try { return await next(context); }
            catch (InvalidGatewayException)
            {
                return IngressRoutes.Problem(context.HttpContext, 401, "INVALID_IDENTITY");
            }
            catch (WireException exception)
            {
                return IngressRoutes.Problem(context.HttpContext,
                    exception.Code == "CAPTURE_PAYLOAD_MISMATCH" ? 422 : 400, exception.Code);
            }
            catch (JsonException)
            {
                return IngressRoutes.Problem(context.HttpContext, 400, "INVALID_CAPTURE_REQUEST");
            }
            catch (NpgsqlException)
            {
                return IngressRoutes.Problem(context.HttpContext, 503, "STORAGE_UNAVAILABLE");
            }
        });

        edge.MapPost("/sessions", async (HttpContext http, IngressStore store, CancellationToken ct) =>
        {
            if (IngressRoutes.CheckBody(http) is { } refusal)
                return refusal;
            var request = await JsonSerializer.DeserializeAsync<CaptureSessionV2>(http.Request.Body, WireJson.Options, ct);
            if (request is null || !request.IsValid())
                return IngressRoutes.Problem(http, 400, "INVALID_CAPTURE_SESSION");
            var reply = await store.RegisterCaptureSessionAsync(IngressRoutes.Fingerprint(http), request, ct);
            return reply.Status == 204 ? Results.NoContent() : IngressRoutes.Problem(http, reply.Status, reply.Code);
        });

        edge.MapGet("/sessions/{sessionId:guid}/commands", async (HttpContext http, IngressStore store,
            Guid sessionId, CancellationToken ct) =>
        {
            if (sessionId == Guid.Empty)
                return IngressRoutes.Problem(http, 400, "INVALID_CAPTURE_SESSION");
            return Results.Json(await store.CaptureQueueAsync(IngressRoutes.Fingerprint(http), sessionId, ct), WireJson.Options);
        });

        edge.MapPost("/commands/{commandId:guid}/evidence", (HttpContext http, IngressStore store,
            Guid commandId, CancellationToken ct) => commandId == Guid.Empty
                ? Task.FromResult(IngressRoutes.Problem(http, 400, "INVALID_CAPTURE_EVIDENCE"))
                : AcceptEvidenceAsync(http, store, commandId, ct));
        edge.MapPost("/unsolicited/evidence", (HttpContext http, IngressStore store, CancellationToken ct) =>
            AcceptEvidenceAsync(http, store, null, ct));
        edge.MapGet("/evidence/{rawId:guid}/receipt", async (HttpContext http, IngressStore store,
            Guid rawId, CancellationToken ct) =>
        {
            var receipt = await store.CaptureEvidenceReceiptAsync(IngressRoutes.Fingerprint(http), rawId, ct);
            return receipt is null
                ? IngressRoutes.Problem(http, 404, "NOT_FOUND")
                : Results.Json(receipt, WireJson.Options);
        });

        edge.MapPost("/commands/{commandId:guid}/status", async (HttpContext http, IngressStore store,
            Guid commandId, CancellationToken ct) =>
        {
            if (IngressRoutes.CheckBody(http) is { } refusal)
                return refusal;
            var request = await JsonSerializer.DeserializeAsync<CaptureStatusV2>(http.Request.Body, WireJson.Options, ct);
            if (commandId == Guid.Empty || request is null || !request.IsValid())
                return IngressRoutes.Problem(http, 400, "INVALID_CAPTURE_STATUS");
            var reply = await store.RecordCaptureStatusAsync(IngressRoutes.Fingerprint(http), commandId, request, ct);
            return reply.Status == 200
                ? Results.Json(new { commandId, reply.Version, reply.State }, WireJson.Options)
                : IngressRoutes.Problem(http, reply.Status, reply.Code);
        });
    }

    private static async Task<IResult> AcceptEvidenceAsync(HttpContext http, IngressStore store, Guid? commandId,
        CancellationToken ct)
    {
        if (IngressRoutes.CheckBody(http) is { } refusal)
            return refusal;
        var evidence = await JsonSerializer.DeserializeAsync<CaptureEvidenceEnvelopeV2>(http.Request.Body, WireJson.Options, ct);
        if (evidence is null)
            return IngressRoutes.Problem(http, 400, "INVALID_CAPTURE_EVIDENCE");

        var reply = await store.AcceptCaptureEvidenceAsync(IngressRoutes.Fingerprint(http), commandId, evidence, ct);
        return reply.Receipt is { } receipt
            ? Results.Json(receipt, WireJson.Options, statusCode: reply.Status)
            : IngressRoutes.Problem(http, reply.Status, reply.Code);
    }
}
