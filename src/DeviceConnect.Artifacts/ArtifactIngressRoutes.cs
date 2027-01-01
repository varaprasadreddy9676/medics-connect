using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text.Json;
using Amazon.Runtime;
using DeviceConnect.Contracts;
using DeviceConnect.Infrastructure.Postgres;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http.Timeouts;
using Microsoft.AspNetCore.Routing;
using Npgsql;

namespace DeviceConnect.Artifacts;

public static class ArtifactIngressRoutes
{
    public static RouteGroupBuilder MapArtifactIngressV2(
        this IEndpointRouteBuilder endpoints, Func<HttpContext, string> gatewayFingerprint,
        bool enableCaptureArtifactLink = false)
    {
        var group = endpoints.MapGroup("/api/v2/edge/artifacts");

        group.MapPost("/uploads", (HttpContext context, ArtifactIngress service, CancellationToken cancellationToken) =>
            Handle(context, async fingerprint =>
            {
                var init = await ReadJsonAsync<ArtifactInitV2>(context, cancellationToken);
                return init is null ? Problem(context, 400, "INVALID_ARTIFACT_METADATA")
                    : Result(context, await service.InitializeAsync(fingerprint, init, cancellationToken));
            }, gatewayFingerprint));

        if (enableCaptureArtifactLink)
        {
            group.MapPost("/capture-links", (HttpContext context, CaptureArtifactLinkIngress service, CancellationToken cancellationToken) =>
                Handle(context, async fingerprint =>
                {
                    var assertion = await ReadJsonAsync<CaptureArtifactLinkAssertionV2>(context, cancellationToken);
                    return assertion is null || !assertion.IsValid()
                        ? Problem(context, 400, "INVALID_CAPTURE_LINK_ASSERTION")
                        : Result(context, await service.LinkAsync(fingerprint, assertion, cancellationToken));
                }, gatewayFingerprint));
        }

        group.MapGet("/uploads/{uploadId:guid}", (HttpContext context, Guid uploadId, ArtifactIngress service, CancellationToken cancellationToken) =>
            Handle(context, async fingerprint => Result(context, await service.StatusAsync(fingerprint, uploadId, cancellationToken)),
                gatewayFingerprint));

        group.MapDelete("/uploads/{uploadId:guid}", (HttpContext context, Guid uploadId, ArtifactIngress service, CancellationToken cancellationToken) =>
            Handle(context, async fingerprint => Result(context, await service.AbortAsync(fingerprint, uploadId, cancellationToken)),
                gatewayFingerprint));

        group.MapPut("/uploads/{uploadId:guid}/parts/{partNumber:int}",
            (HttpContext context, Guid uploadId, int partNumber, ArtifactIngress service, CancellationToken cancellationToken) =>
                Handle(context, async fingerprint =>
                {
                    if (!MatchesType(context.Request, "application/octet-stream"))
                    {
                        return Problem(context, 415, "MEDIA_TYPE_NOT_SUPPORTED");
                    }

                    var length = context.Request.ContentLength;
                    if (length > ArtifactV2.PartBytes)
                    {
                        return Problem(context, 413, "PAYLOAD_TOO_LARGE");
                    }

                    if (length is not > 0)
                    {
                        return Problem(context, 400, "PART_CONTENT_LENGTH_REQUIRED");
                    }

                    if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } bodySize)
                    {
                        bodySize.MaxRequestBodySize = ArtifactV2.PartBytes;
                    }

                    if (!context.Request.Headers.TryGetValue(ArtifactV2.PartDigestHeader, out var digests) ||
                        digests.Count != 1 || !WireJson.IsDigest(digests[0]))
                    {
                        return Problem(context, 400, "INVALID_PART_DIGEST");
                    }

                    var part = new ArtifactPartV2(partNumber, (int)length.Value, digests[0]!);
                    return Result(context, await service.StagePartAsync(fingerprint, uploadId, part, context.Request.Body, cancellationToken));
                }, gatewayFingerprint));

        group.MapPost("/uploads/{uploadId:guid}/complete",
            (HttpContext context, Guid uploadId, ArtifactIngress service, CancellationToken cancellationToken) =>
                Handle(context, async fingerprint =>
                {
                    var complete = await ReadJsonAsync<ArtifactCompleteV2>(context, cancellationToken);
                    return complete is null ? Problem(context, 400, "INVALID_PART_MANIFEST")
                        : Result(context, await service.CompleteAsync(fingerprint, uploadId, complete, cancellationToken));
                }, gatewayFingerprint)).WithRequestTimeout(TimeSpan.FromMinutes(3));

        group.MapGet("/raw-records/{rawId:guid}/receipt",
            (HttpContext context, Guid rawId, ArtifactIngress service, CancellationToken cancellationToken) =>
                Handle(context, async fingerprint => Result(context, await service.ReceiptAsync(fingerprint, rawId, cancellationToken)),
                    gatewayFingerprint));

        return group;
    }

    private static async Task<IResult> Handle(HttpContext context, Func<string, Task<IResult>> operation,
        Func<HttpContext, string> gatewayFingerprint)
    {
        context.Response.Headers.CacheControl = "no-store";
        var fingerprint = gatewayFingerprint(context);
        if (!WireJson.IsDigest(fingerprint))
        {
            return Problem(context, 401, "INVALID_IDENTITY");
        }

        try
        {
            return await operation(fingerprint);
        }
        catch (InvalidGatewayException)
        {
            return Problem(context, 401, "INVALID_IDENTITY");
        }
        catch (BadHttpRequestException error)
        {
            return error.StatusCode switch
            {
                413 => Problem(context, 413, "PAYLOAD_TOO_LARGE"),
                415 => Problem(context, 415, "MEDIA_TYPE_NOT_SUPPORTED"),
                _ => Problem(context, 400, "INVALID_REQUEST"),
            };
        }
        catch (JsonException)
        {
            return Problem(context, 400, "INVALID_REQUEST");
        }
        catch (Exception exception) when (exception is NpgsqlException or AmazonServiceException or IOException or HttpRequestException)
        {
            return Problem(context, 503, "ARTIFACT_STORAGE_UNAVAILABLE");
        }
    }

    private static async Task<T?> ReadJsonAsync<T>(HttpContext context, CancellationToken cancellationToken)
    {
        if (!MatchesType(context.Request, "application/json"))
        {
            throw new BadHttpRequestException("Unsupported upload JSON media type.", StatusCodes.Status415UnsupportedMediaType);
        }

        if (context.Request.ContentLength > ArtifactV2.MaxJsonBytes)
        {
            throw new BadHttpRequestException("Metadata too large.", StatusCodes.Status413PayloadTooLarge);
        }

        var buffer = new byte[ArtifactV2.MaxJsonBytes + 1];
        var observed = await context.Request.Body.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken);
        if (observed > ArtifactV2.MaxJsonBytes)
        {
            throw new BadHttpRequestException("Metadata too large.", StatusCodes.Status413PayloadTooLarge);
        }

        return JsonSerializer.Deserialize<T>(buffer.AsSpan(0, observed), WireJson.Options);
    }

    private static bool MatchesType(HttpRequest request, string expected) =>
        MediaTypeHeaderValue.TryParse(request.ContentType, out var type) &&
        string.Equals(type.MediaType, expected, StringComparison.OrdinalIgnoreCase) &&
        (type.CharSet is null || string.Equals(type.CharSet, "utf-8", StringComparison.OrdinalIgnoreCase)) &&
        (!request.Headers.TryGetValue("Content-Encoding", out var enc) || enc.Count == 1 && enc[0] == "identity");

    private static IResult Result<T>(HttpContext context, ArtifactOutcome<T> reply)
    {
        if (reply.Status == 204)
        {
            return Results.NoContent();
        }

        if (reply.Value is not null && reply.Status is >= 200 and < 300)
        {
            return Results.Json(reply.Value, WireJson.Options, statusCode: reply.Status);
        }

        return reply.Status is >= 200 and < 300 ? Problem(context, 503, "ARTIFACT_RESPONSE_UNAVAILABLE")
            : Problem(context, reply.Status, reply.Code);
    }

    private static IResult Problem(HttpContext context, int status, string code)
    {
        if (status == 429)
        {
            context.Response.Headers.RetryAfter = "2";
        }

        return Results.Problem(statusCode: status, title: "Artifact operation refused.",
            extensions: new Dictionary<string, object?> { ["code"] = code, ["traceId"] = Activity.Current?.Id ?? context.TraceIdentifier });
    }
}
