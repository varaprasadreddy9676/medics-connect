using System.Net.Http.Headers;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Artifacts;
using Npgsql;

internal static partial class ControlRoutes
{
    internal static void MapControl(this WebApplication app, bool enableIssuanceV2, bool enableArtifacts, bool enableCapture, bool enableStudio)
    {
        var scoped = app.MapGroup("/api").RequireAuthorization();
        scoped.AddEndpointFilter(async (context, next) =>
        {
            try { return await next(context); }
            catch (JsonException) { return Format(context.HttpContext, Reply.Error(400, "INVALID_REQUEST")); }
            catch (CaptureDirectRouteUnavailableException)
            {
                return Format(context.HttpContext, Reply.Error(409, "CAPTURE_DIRECT_ROUTE_UNAVAILABLE"));
            }
            catch (BadHttpRequestException exception) when (exception.StatusCode == 413)
            {
                return Format(context.HttpContext, Reply.Error(413, "PAYLOAD_TOO_LARGE"));
            }
            catch (NpgsqlException exception)
            {
                LogStorageFailure(context.HttpContext, exception);
                return Format(context.HttpContext, Reply.Error(503, "STORAGE_UNAVAILABLE"));
            }
        });

        if (app.Configuration.GetValue<bool>("DC_ENABLE_RELAY_STATUS_V2"))
            MapRelayStatus(scoped);

        if (enableStudio)
        {
            MapReferenceStudio(scoped);
            MapStudioRegistry(scoped);
        }

        var api = scoped.MapGroup("/v1");
        api.MapPost("/contexts", (HttpContext http, ReviewStore store, CancellationToken ct) =>
            Write<ContextRequest>(http, store, "context:write", "CONTEXT_CLIENT", true, r => r.IsValid(),
                (tx, p, body, key) => ReviewStore.PutContextAsync(tx, p, body, key, ct), ct));

        api.MapGet("/review-items", (HttpContext http, ReviewStore store, string? cursor, int? limit, CancellationToken ct) =>
        {
            if ((cursor is not null && !WireJson.IsId(cursor)) || limit is < 1 or > 100)
                return Task.FromResult(Format(http, Reply.Error(400, "INVALID_CURSOR")));
            return Run(http, store, "technical:review", "HUMAN",
                (tx, p) => ReviewStore.ListAsync(tx, p, cursor is null ? Guid.Empty : Guid.Parse(cursor), limit ?? 30, ct), ct);
        });

        api.MapGet("/review-items/{id}", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
            WithId(http, id, raw => Run(http, store, "technical:review", "HUMAN",
                (tx, p) => ReviewStore.DetailAsync(tx, p, raw, ct), ct)));

        api.MapPost("/review-items/{id}/approve", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
            WithId(http, id, raw => Write<ApproveRequest>(http, store, "technical:approve", "HUMAN", true, r => r.IsValid(),
                (tx, p, body, key) => ReviewStore.ApproveAsync(tx, p, raw, body, key, ct), ct)));

        api.MapPost("/review-items/{id}/reject", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
            WithId(http, id, raw => Write<RejectRequest>(http, store, "technical:approve", "HUMAN", true, r => r.IsValid(),
                (tx, p, body, key) => ReviewStore.RejectAsync(tx, p, raw, body, key, ct), ct)));

        api.MapGet("/results/{id}/revisions/{revision:int}",
            (HttpContext http, ReviewStore store, string id, int revision, CancellationToken ct) =>
                WithId(http, id, result => Run(http, store, "results:read", "DESTINATION_CLIENT",
                    (tx, p) => ReviewStore.ResultAsync(tx, p, result, revision, ct), ct)));

        api.MapPost("/results/{id}/reprocess", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
            WithId(http, id, result => Write<ReprocessRequest>(http, store, "technical:reprocess", "HUMAN", true, r => r.IsValid(),
                (tx, p, body, key) => ReviewStore.ReprocessAsync(tx, p, result, body, key, ct), ct)));

        api.MapGet("/operations/health", (HttpContext http, ReviewStore store, CancellationToken ct) =>
            Run(http, store, "ops:read", "HUMAN", (tx, p) =>
                ReviewStore.OperationalHealthAsync(tx, p, ct), ct));

        api.MapGet("/deliveries/{id}", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
            WithId(http, id, eventId => Run(http, store, "delivery:read", "HUMAN",
                (tx, p) => ReviewStore.DeliveryAsync(tx, p, eventId, ct), ct)));

        api.MapPost("/deliveries/{id}/retry", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
            WithId(http, id, eventId => Write<RetryDeliveryRequest>(http, store, "delivery:retry", "HUMAN", false,
                r => r.IsValid(), (tx, p, body, _) => ReviewStore.RetryDeliveryAsync(tx, p, eventId, body, ct), ct)));

        api.MapPost("/consumer-receipts", (HttpContext http, ReviewStore store, CancellationToken ct) =>
            Write<ConsumerReceiptRequest>(http, store, "receipts:write", "DESTINATION_CLIENT", false, r => r.IsValid(),
                (tx, p, body, _) => ReviewStore.RecordReceiptAsync(tx, p, body, ct), ct));

        if (enableCapture)
        {
            MapCapturePolicy(scoped);
            MapCanonicalCapture(scoped);
            if (Environment.GetEnvironmentVariable("DC_CAPTURE_DIRECT_ENABLED") == "1")
                MapDirectCaptureReceipts(scoped);
            if (app.Configuration.GetValue<bool>("DC_ENABLE_CAPTURE_CORRECTION_ASSERTIONS_V2"))
            {
                MapCaptureCorrectionAssertions(scoped);
                if (Environment.GetEnvironmentVariable("DC_ENABLE_CAPTURE_CORRECTION_PUBLICATION_V2") == "1")
                    MapCaptureCorrectionPublication(scoped);
            }
            if (app.Configuration.GetValue<bool>("DC_ENABLE_CAPTURE_OPERATOR_COMMANDS_V2"))
                MapCaptureOperatorCommands(scoped);
            scoped.MapPost("/v2/capture-commands", (HttpContext http, ReviewStore store, CaptureSigner signer, CancellationToken ct) =>
                Write<RequestCaptureV2>(http, store, "capture:request", "HUMAN", true, request => request.IsValid(),
                    (tx, p, request, key) => ReviewStore.RequestCaptureAsync(tx, p, request, key, signer, ct), ct));
        }

        if (enableCapture && enableArtifacts && app.Configuration.GetValue<bool>("DC_ENABLE_CAPTURE_ARTIFACT_LINK_V2"))
            MapCaptureOperatorArtifactPreview(scoped);

        if (enableArtifacts)
        {
            scoped.MapGet("/v2/artifacts/{rawId}", (HttpContext http, ReviewStore store,
                ArtifactAttachmentService attachments, string rawId, CancellationToken ct) =>
                WithId(http, rawId, id => OpenArtifactAsync(http, store, attachments, id, ct)));
        }

        if (enableIssuanceV2)
        {
            var issuance = scoped.MapGroup("/v2/contexts");
            issuance.MapPost("", (HttpContext http, ReviewStore store, CancellationToken ct) =>
                Write<IssueContextRequest>(http, store, "context:write", "CONTEXT_CLIENT", true,
                    request => request.IsValid(), (tx, p, request, key) =>
                        ReviewStore.IssueContextAsync(tx, p, request, key, ct), ct));
            issuance.MapPost("/{id}/versions", (HttpContext http, ReviewStore store, string id, CancellationToken ct) =>
                WithId(http, id, contextId => Write<IssueRevisionRequest>(http, store, "context:write", "CONTEXT_CLIENT",
                    true, request => request.IsValid(), (tx, p, request, key) =>
                        ReviewStore.IssueRevisionAsync(tx, p, contextId, request, key, ct), ct)));
        }
    }

    private static Task<IResult> WithId(HttpContext http, string id, Func<Guid, Task<IResult>> execute) =>
        WireJson.IsId(id) ? execute(Guid.Parse(id)) : Task.FromResult(Format(http, Reply.Error(404, "NOT_FOUND")));

    private static async Task<IResult> Write<T>(HttpContext http, ReviewStore store, string scope, string kind,
        bool requireKey, Func<T, bool> valid, Func<NpgsqlTransaction, Principal, T, string, Task<Reply>> execute,
        CancellationToken ct) where T : class
    {
        if (!MediaTypeHeaderValue.TryParse(http.Request.ContentType, out var media) ||
            !string.Equals(media.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            (media.CharSet is not null && !string.Equals(media.CharSet, "utf-8", StringComparison.OrdinalIgnoreCase)) ||
            http.Request.Headers.ContainsKey("Content-Encoding"))
            return Format(http, Reply.Error(415, "MEDIA_TYPE_NOT_SUPPORTED"));

        var key = http.Request.Headers["Idempotency-Key"].ToString();
        if (requireKey && !Inputs.IsOpaque(key))
            return Format(http, Reply.Error(400, "INVALID_IDEMPOTENCY_KEY"));

        var body = await JsonSerializer.DeserializeAsync<T>(http.Request.Body, WireJson.Options, ct);
        if (body is null || !valid(body))
            return Format(http, Reply.Error(400, "INVALID_REQUEST"));

        return await Run(http, store, scope, kind, (tx, p) => execute(tx, p, body, key), ct);
    }

    private static async Task<IResult> Run(HttpContext http, ReviewStore store, string scope, string kind,
        Func<NpgsqlTransaction, Principal, Task<Reply>> operation, CancellationToken ct)
    {
        var actor = ReadActor(http, out var refusal);
        return actor is null ? Format(http, refusal)
            : Format(http, await store.ScopedAsync(actor, scope, kind, operation, ct));
    }

    private static async Task<IResult> OpenArtifactAsync(HttpContext http, ReviewStore store,
        ArtifactAttachmentService attachments, Guid rawId, CancellationToken ct)
    {
        var actor = ReadActor(http, out var refusal);
        if (actor is null)
            return Format(http, refusal);

        Principal? granted = null;
        var status = await store.ScopedAsync(actor, "artifact:read", "HUMAN", (_, principal) =>
        {
            granted = principal;
            return Task.FromResult(Reply.Body(200, true));
        }, ct);
        return granted is { } permit
            ? await attachments.OpenAuthorizedActorAsync(new(permit.Tenant, permit.Facility), permit.Actor, rawId, ct)
            : Format(http, status);
    }

    private static TokenActor? ReadActor(HttpContext http, out Reply refusal)
    {
        var issuer = http.User.FindFirst("iss")?.Value;
        var subject = http.User.FindFirst("sub")?.Value;
        if (issuer is not { Length: > 0 and <= 512 } || subject is not { Length: > 0 and <= 256 })
        {
            refusal = Reply.Error(403, "SCOPE_FORBIDDEN");
            return null;
        }

        Guid? facility = null;
        var selected = http.Request.Query["facilityId"];
        if (selected.Count > 0)
        {
            if (selected.Count != 1 || !WireJson.IsId(selected[0]))
            {
                refusal = Reply.Error(400, "INVALID_FACILITY");
                return null;
            }
            facility = Guid.Parse(selected[0]!);
        }

        var scopes = http.User.FindAll("scope").SelectMany(claim =>
            claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)).ToArray();
        refusal = default;
        return new(issuer, subject, scopes, facility);
    }

    private static IResult Format(HttpContext http, Reply reply)
    {
        OperationalMetrics.RecordResponse("control", reply.Status, reply.Code ?? "OK");
        if (reply.ExactBody is { } canonical)
            return Results.Bytes(canonical, "application/json");
        if (reply.Payload is { } payload)
            return Results.Json(payload, WireJson.Options, statusCode: reply.Status);

        return Results.Json(new
        {
            type = "urn:deviceconnect:problem:" + reply.Code!.Replace('_', '-').ToLowerInvariant(),
            title = reply.Code.Replace('_', ' '),
            status = reply.Status,
            code = reply.Code,
            traceId = http.TraceIdentifier
        }, WireJson.Options, "application/problem+json", reply.Status);
    }
    private static void LogStorageFailure(HttpContext http, NpgsqlException exception)
    {
        var logger = http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("DeviceConnect.Control");
        logger.LogWarning("Storage unavailable {DatabaseState} {TraceId}",
            exception is PostgresException postgres ? postgres.SqlState : "CONNECTION", http.TraceIdentifier);
    }
}
