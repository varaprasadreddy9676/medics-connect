using System.Net.Http.Headers;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Infrastructure.Postgres;
using Npgsql;

internal static class IngressRoutes
{
    internal static void MapIngress(this WebApplication app)
    {
        var edge = app.MapGroup("/api/v1/edge");
        edge.AddEndpointFilter(async (context, next) =>
        {
            var http = context.HttpContext;
            try
            {
                return await next(context);
            }
            catch (InvalidGatewayException)
            {
                return Problem(http, 401, "INVALID_IDENTITY");
            }
            catch (WireException exception)
            {
                var status = exception.Code == "HASH_OR_LENGTH_MISMATCH" ? 422 : 400;
                return Problem(http, status, exception.Code);
            }
            catch (JsonException)
            {
                return Problem(http, 400, "INVALID_ENVELOPE");
            }
            catch (BadHttpRequestException exception) when (exception.StatusCode == 413)
            {
                return Problem(http, 413, "PAYLOAD_TOO_LARGE");
            }
            catch (NpgsqlException exception)
            {
                LogStorageFailure(http, exception);
                return Problem(http, 503, "STORAGE_UNAVAILABLE");
            }
        });

        edge.MapGet("/assignments", async (HttpContext http, IngressStore ingress, CancellationToken ct) =>
            Results.Json(await ingress.AssignmentsAsync(Fingerprint(http), ct), WireJson.Options));

        edge.MapGet("/raw-records/{rawId}/receipt", async (string rawId, HttpContext http, IngressStore ingress,
            CancellationToken ct) =>
        {
            if (!WireJson.IsId(rawId))
                return Problem(http, 404, "NOT_FOUND");
            var receipt = await ingress.ReceiptAsync(Fingerprint(http), Guid.Parse(rawId), ct);
            return receipt is null ? Problem(http, 404, "NOT_FOUND") : Results.Json(receipt, WireJson.Options);
        });

        edge.MapPost("/raw-records", async (HttpContext http, IngressStore ingress, CancellationToken ct) =>
        {
            if (CheckBody(http) is { } refusal)
                return refusal;
            var envelope = await JsonSerializer.DeserializeAsync<RawEnvelope>(http.Request.Body, WireJson.Options, ct)
                ?? throw new JsonException();
            var outcome = await ingress.IngestAsync(Fingerprint(http), envelope, ct);
            if (outcome.Receipt is null)
                return Problem(http, outcome.Status, outcome.Code, outcome.ExpectedSequence);
            OperationalMetrics.RecordResponse("ingress", outcome.Status, outcome.Code);
            return Results.Json(outcome.Receipt, WireJson.Options, statusCode: outcome.Status);
        });

        edge.MapPost("/heartbeat", async (HttpContext http, IngressStore ingress, CancellationToken ct) =>
        {
            if (CheckBody(http) is { } refusal)
                return refusal;
            var sample = await JsonSerializer.DeserializeAsync<GatewayHeartbeat>(http.Request.Body, WireJson.Options, ct)
                ?? throw new JsonException();
            return await ingress.HeartbeatAsync(Fingerprint(http), sample, ct)
                ? Results.NoContent()
                : Problem(http, 400, "INVALID_ENVELOPE");
        });
    }

    internal static string Fingerprint(HttpContext http) =>
        http.Connection.ClientCertificate is { } certificate ? WireJson.Sha256(certificate.RawData) : "";

    internal static IResult Problem(HttpContext http, int status, string code, string? expectedSequence = null)
    {
        OperationalMetrics.RecordResponse("ingress", status, code);
        var details = new Dictionary<string, object?>
        {
            ["type"] = "urn:deviceconnect:problem:" + code.Replace('_', '-').ToLowerInvariant(),
            ["title"] = code.Replace('_', ' '),
            ["status"] = status,
            ["code"] = code,
            ["traceId"] = http.TraceIdentifier
        };
        if (expectedSequence is not null)
            details.Add("expectedSequence", expectedSequence);
        return Results.Json(details, WireJson.Options, "application/problem+json", status);
    }

    internal static IResult? CheckBody(HttpContext http)
    {
        if (http.Request.ContentLength > WireJson.MaxEnvelopeBytes)
            return Problem(http, 413, "PAYLOAD_TOO_LARGE");
        if (!MediaTypeHeaderValue.TryParse(http.Request.ContentType, out var type) ||
            !string.Equals(type.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            (type.CharSet is not null && !string.Equals(type.CharSet, "utf-8", StringComparison.OrdinalIgnoreCase)) ||
            http.Request.Headers.ContainsKey("Content-Encoding"))
        {
            return Problem(http, 415, "MEDIA_TYPE_NOT_SUPPORTED");
        }
        return null;
    }
    private static void LogStorageFailure(HttpContext http, NpgsqlException exception)
    {
        var logger = http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("DeviceConnect.Ingress");
        logger.LogWarning("Storage unavailable {DatabaseState} {TraceId}",
            exception is PostgresException postgres ? postgres.SqlState : "CONNECTION", http.TraceIdentifier);
    }
}
