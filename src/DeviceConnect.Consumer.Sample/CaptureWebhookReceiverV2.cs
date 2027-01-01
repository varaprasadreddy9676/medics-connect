using System.Net.Http.Headers;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Consumer.Sample;

internal sealed record CaptureWebhookScopeV2(
    Guid TenantId,
    Guid FacilityId,
    Guid RouteId,
    Guid DestinationId,
    string KeyId,
    byte[] Key,
    Guid ContextId,
    int ContextRevision,
    Guid IssuanceId,
    string Issuer,
    string ExternalIdentifier)
{
    internal AudienceWebhookScopeV2 Audience => new(TenantId, FacilityId, RouteId, DestinationId);

    internal bool IsValid => TenantId != Guid.Empty && FacilityId != Guid.Empty && RouteId != Guid.Empty && DestinationId != Guid.Empty &&
        WebhookSignature.IsKeyId(KeyId) && Key is { Length: >= 32 and <= 128 } &&
        ContextId != Guid.Empty && ContextRevision > 0 && IssuanceId != Guid.Empty &&
        Issuer is { Length: > 0 and <= 256 } && Uri.TryCreate(Issuer, UriKind.Absolute, out _) &&
        ExternalIdentifier is { Length: >= 6 and <= 64 } &&
        ExternalIdentifier.StartsWith("TEST-", StringComparison.Ordinal) &&
        ExternalIdentifier.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
}

internal sealed record CaptureWebhookAdmissionV2(CanonicalCaptureEventV2 Event, byte[] EventBytes,
    CanonicalCaptureV2 Capture, byte[] Representation, string EventSha256, string AttemptId);

internal sealed class CaptureWebhookReceiverV2(
    CaptureWebhookScopeV2 scope,
    TimeProvider clock,
    Func<CanonicalCaptureEventV2, CancellationToken, Task<byte[]?>> readRevision,
    Func<CaptureWebhookAdmissionV2, CancellationToken, Task<bool>> stage)
{
    internal async Task<IResult> ReceiveAsync(HttpRequest request, CancellationToken shutdown)
    {
        if (!scope.IsValid)
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        if (!MediaTypeHeaderValue.TryParse(request.ContentType, out var contentType) ||
            !string.Equals(contentType.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            (contentType.CharSet is not null && !string.Equals(contentType.CharSet, "utf-8", StringComparison.OrdinalIgnoreCase)) ||
            (request.Headers.TryGetValue("Content-Encoding", out var encoding) && encoding != "identity"))
            return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);

        var audienceHeaders = ReadAudience(request);
        if (audienceHeaders is null || audienceHeaders.Scope != scope.Audience || audienceHeaders.KeyId != scope.KeyId ||
            request.Headers["X-DC-Tenant-Id"][0] != scope.TenantId.ToString("D") ||
            request.Headers["X-DC-Facility-Id"][0] != scope.FacilityId.ToString("D") ||
            request.Headers["X-DC-Route-Id"][0] != scope.RouteId.ToString("D") ||
            request.Headers["X-DC-Audience"][0] != scope.DestinationId.ToString("D"))
            return Results.Unauthorized();

        if (request.ContentLength is > DirectDelivery.MaxEventBytes)
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        byte[] eventBytes;
        try
        {
            eventBytes = await PinnedHttps.ReadBoundedAsync(request.Body, request.ContentLength,
                DirectDelivery.MaxEventBytes, deadline.Token);
        }
        catch (InvalidDataException)
        {
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }
        catch (OperationCanceledException) when (!shutdown.IsCancellationRequested)
        {
            return Results.StatusCode(StatusCodes.Status408RequestTimeout);
        }

        if (!AudienceWebhookV2.Verify(eventBytes, audienceHeaders, scope.Audience, scope.KeyId, scope.Key, clock.GetUtcNow()))
            return Results.Unauthorized();

        CanonicalCaptureEventV2 item;
        try
        {
            item = JsonSerializer.Deserialize<CanonicalCaptureEventV2>(eventBytes, WireJson.Options)
                ?? throw new JsonException();
        }
        catch (JsonException)
        {
            return Results.BadRequest();
        }

        if (!item.IsEligibleFor(scope.DestinationId) || item.EventId.ToString("D") != audienceHeaders.EventId ||
            !WireJson.IsLaneInteger(item.Cursor))
            return Results.BadRequest();

        byte[]? representation;
        try
        {
            representation = await readRevision(item, deadline.Token);
        }
        catch (OperationCanceledException) when (!shutdown.IsCancellationRequested)
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
        catch (Exception error) when (error is HttpRequestException or IOException)
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }

        var capture = item.ReadEligibleRepresentation(representation);
        if (capture is null || capture.Context.ContextId != scope.ContextId || capture.Context.Revision != scope.ContextRevision ||
            capture.Context.IssuanceId != scope.IssuanceId || capture.Context.Identifier.Issuer != scope.Issuer ||
            capture.Context.Identifier.Value != scope.ExternalIdentifier)
            return Results.Conflict();

        try
        {
            var admission = new CaptureWebhookAdmissionV2(item, eventBytes, capture, representation!,
                WireJson.Sha256(eventBytes), audienceHeaders.AttemptId);
            return await stage(admission, deadline.Token)
                ? Results.NoContent()
                : Results.Conflict();
        }
        catch (OperationCanceledException) when (!shutdown.IsCancellationRequested)
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
        catch (Exception error) when (error is IOException or JsonException or SqliteException)
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }

    private static AudienceWebhookHeadersV2? ReadAudience(HttpRequest request)
    {
        var tenant = Single(request, "X-DC-Tenant-Id", 36);
        var facility = Single(request, "X-DC-Facility-Id", 36);
        var route = Single(request, "X-DC-Route-Id", 36);
        var destination = Single(request, "X-DC-Audience", 36);
        var eventId = Single(request, WebhookHeaders.EventIdName, 36);
        var attemptId = Single(request, WebhookHeaders.AttemptIdName, 36);
        var timestamp = Single(request, WebhookHeaders.TimestampName, 19);
        var keyId = Single(request, WebhookHeaders.KeyIdName, 64);
        var signature = Single(request, WebhookHeaders.SignatureName, 67);
        if (!Guid.TryParseExact(tenant, "D", out var tenantId) || !Guid.TryParseExact(facility, "D", out var facilityId) ||
            !Guid.TryParseExact(route, "D", out var routeId) || !Guid.TryParseExact(destination, "D", out var destinationId) ||
            eventId is null || attemptId is null || timestamp is null || keyId is null || signature is null)
            return null;
        return new AudienceWebhookHeadersV2(new AudienceWebhookScopeV2(tenantId, facilityId, routeId, destinationId),
            eventId, attemptId, timestamp, keyId, signature);
    }

    private static string? Single(HttpRequest request, string name, int maximum) =>
        request.Headers.TryGetValue(name, out var values) && values.Count == 1 &&
        values[0] is { Length: > 0 } value && value.Length <= maximum ? value : null;
}
