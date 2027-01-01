using System.Net.Http.Headers;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Ownership;
using Npgsql;

namespace DeviceConnect.Cloud.RecoveryApi;

internal static class RecoveryRoutes
{
    internal static void MapRecovery(this WebApplication app)
    {
        var routes = app.MapGroup("/api/v2/recovery/cases").RequireAuthorization();
        routes.MapPost("", (HttpContext http, RecoveryStore store, CancellationToken ct) =>
            Body<CreateRecoveryCase>(http, 16_384, (a, input) => store.RequestAsync(a, input, ct), ct));
        routes.MapGet("/{id:guid}", (HttpContext http, RecoveryStore store, Guid id, CancellationToken ct) =>
            Actor(http, a => store.DetailsAsync(a, id, ct)));
        routes.MapGet("/{id:guid}/receipts", (HttpContext http, RecoveryStore store, Guid id, long? afterSequence,
            int? limit, CancellationToken ct) =>
            afterSequence is < 0 || limit is < 1 or > 100
                ? Task.FromResult(Format(http, RecoveryReply.Error(400, "RECOVERY_CURSOR_INVALID")))
                : Actor(http, a => store.ReceiptsAsync(a, id, afterSequence ?? 0, limit ?? 30, ct)));
        routes.MapPost("/{id:guid}/approve", (HttpContext http, RecoveryStore store, Guid id, CancellationToken ct) =>
            Body<ApprovalRequest>(http, 16_384, (a, input) => store.ApproveAsync(a, id, input, ct), ct));
        routes.MapPost("/{id:guid}/revoke", (HttpContext http, RecoveryStore store, Guid id, CancellationToken ct) =>
            Body<RevokeRequest>(http, 16_384, (a, input) => store.RevokeAsync(a, id, input, ct), ct));
        routes.MapPost("/{id:guid}/import", (HttpContext http, RecoveryStore store, Guid id, CancellationToken ct) =>
            Body<HistoricalExport>(http, 9 * 1024 * 1024, (a, input) => store.ImportAsync(a, id, input, ct), ct))
            .RequireRateLimiting("historical-import");
    }

    private static Task<IResult> Body<T>(HttpContext http, int max, Func<TokenSubject, T, Task<RecoveryReply>> execute,
        CancellationToken ct) where T : class =>
        Actor(http, async actor =>
        {
            if (!MediaTypeHeaderValue.TryParse(http.Request.ContentType, out var media) ||
                !string.Equals(media.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
                http.Request.Headers.ContainsKey("Content-Encoding"))
                return RecoveryReply.Error(415, "RECOVERY_MEDIA_TYPE_NOT_SUPPORTED");

            if (http.Request.ContentLength is { } length && length > max)
                return RecoveryReply.Error(413, "RECOVERY_REQUEST_TOO_LARGE");

            var maxBody = http.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>();
            if (maxBody is { IsReadOnly: false })
                maxBody.MaxRequestBodySize = max;

            var written = await JsonSerializer.DeserializeAsync<T>(http.Request.Body, WireJson.Options, ct);
            if (written is null || (written is HistoricalExport export && (export.SignedManifest?.Content is null ||
                export.SignedManifest.DetachedCms is null || export.Ciphertext is null)))
                return RecoveryReply.Error(400, "RECOVERY_REQUEST_INVALID");

            return await execute(actor, written);
        });

    private static async Task<IResult> Actor(HttpContext http, Func<TokenSubject, Task<RecoveryReply>> execute)
    {
        try
        {
            var issuer = http.User.FindFirst("iss")?.Value;
            var subject = http.User.FindFirst("sub")?.Value;
            var client = http.User.FindFirst("azp")?.Value;
            if (issuer is not { Length: > 0 and <= 512 } || subject is not { Length: > 0 and <= 256 } ||
                client is not { Length: > 0 and <= 128 })
                return Format(http, RecoveryReply.Error(403, "RECOVERY_SCOPE_FORBIDDEN"));

            Guid? facility = null;
            if (http.Request.Query.TryGetValue("facilityId", out var selected))
            {
                if (selected.Count != 1 || !WireJson.IsId(selected[0]))
                    return Format(http, RecoveryReply.Error(400, "RECOVERY_FACILITY_INVALID"));
                facility = Guid.Parse(selected[0]!);
            }

            var scopes = http.User.FindAll("scope")
                .SelectMany(claim => claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)).ToArray();
            return Format(http, await execute(new TokenSubject(issuer, subject, client, scopes, facility)));
        }
        catch (JsonException)
        {
            return Format(http, RecoveryReply.Error(400, "RECOVERY_REQUEST_INVALID"));
        }
        catch (BadHttpRequestException error) when (error.StatusCode == 413)
        {
            return Format(http, RecoveryReply.Error(413, "RECOVERY_REQUEST_TOO_LARGE"));
        }
        catch (NpgsqlException)
        {
            return Format(http, RecoveryReply.Error(503, "RECOVERY_STORAGE_UNAVAILABLE"));
        }
    }

    private static IResult Format(HttpContext http, RecoveryReply reply) => reply.Code is { } error
        ? Results.Json(new { code = error, status = reply.Status, traceId = http.TraceIdentifier },
            WireJson.Options, "application/problem+json", reply.Status)
        : Results.Json(reply.Payload, WireJson.Options, statusCode: reply.Status);
}
