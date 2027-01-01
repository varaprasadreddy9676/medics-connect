using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;

namespace DeviceConnect.Cloud.Dispatcher;

public sealed class WebhookSender(HttpClient client, Uri origin, string keyId, byte[] key, TimeProvider clock)
{
    public async Task<SendObservation> SendAsync(DeliveryLease lease, CancellationToken shutdown)
    {
        if (lease.KeyId != keyId || !Uri.TryCreate(lease.ApprovedOrigin, UriKind.Absolute, out var approved) ||
            !PinnedHttps.IsOrigin(approved) || approved != origin || lease.DeadlineUtc <= clock.GetUtcNow().UtcDateTime)
        {
            return new SendObservation(SendOutcome.RouteRefused);
        }

        AudienceWebhookScopeV2? captureScope = null;
        if (lease.CaptureDirectRouteId is { } routeId)
        {
            if (routeId == Guid.Empty || lease.Scope.TenantId == Guid.Empty || lease.Scope.FacilityId == Guid.Empty ||
                lease.Scope.DestinationId == Guid.Empty || lease.AttemptId == Guid.Empty ||
                !WebhookSignature.IsKeyId(keyId) || key.Length < 32)
            {
                return new SendObservation(SendOutcome.RouteRefused);
            }

            captureScope = new(lease.Scope.TenantId, lease.Scope.FacilityId, routeId, lease.Scope.DestinationId);
        }

        try
        {
            if (captureScope is null)
            {
                var outgoing = DirectDelivery.ReadEvent(lease.Body);
                if (outgoing.Id != lease.EventId.ToString("D") || outgoing.Data.ResultId != lease.ResultId.ToString("D") ||
                    outgoing.Data.Revision != lease.Revision || outgoing.Type != lease.EventType)
                {
                    return new SendObservation(SendOutcome.InvalidEvent);
                }
            }
            else if (lease.Body is not { Length: > 0 and <= DirectDelivery.MaxEventBytes } ||
                JsonSerializer.Deserialize<CanonicalCaptureEventV2>(lease.Body, WireJson.Options) is not { } capture ||
                !capture.IsEligibleFor(captureScope.DestinationId) || !WireJson.IsLaneInteger(capture.Cursor) ||
                capture.EventId != lease.EventId || capture.ResultId != lease.ResultId ||
                capture.Revision != lease.Revision || capture.EventType != lease.EventType)
            {
                return new SendObservation(SendOutcome.InvalidEvent);
            }
        }
        catch (Exception exception) when (exception is InvalidDataException or JsonException)
        {
            return new SendObservation(SendOutcome.InvalidEvent);
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        var path = captureScope is null ? DirectDelivery.EventPath : DirectDelivery.CaptureEventPath;
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(origin, path))
        {
            Content = new ByteArrayContent(lease.Body),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        var eventId = lease.EventId.ToString("D");
        var attemptId = lease.AttemptId.ToString("D");
        var now = clock.GetUtcNow();
        if (captureScope is null)
            WebhookSignature.Sign(lease.Body, eventId, attemptId, keyId, key, now).Apply(request);
        else
            AudienceWebhookV2.Sign(lease.Body, captureScope, eventId, attemptId, keyId, key, now).Apply(request);

        try
        {
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            var status = (int)response.StatusCode;
            if (response.IsSuccessStatusCode)
            {
                return new SendObservation(SendOutcome.TransportAccepted, status);
            }

            var retry = response.Headers.RetryAfter;
            var delay = retry?.Delta ?? (retry?.Date - clock.GetUtcNow());
            if (response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                return new SendObservation(SendOutcome.RateLimited, status, delay);
            }

            if (status >= 500)
            {
                return new SendObservation(SendOutcome.RemoteFailure, status, delay);
            }

            return new SendObservation(SendOutcome.Rejected, status);
        }
        catch (OperationCanceledException) when (!shutdown.IsCancellationRequested)
        {
            return new SendObservation(SendOutcome.NoResponse);
        }
        catch (HttpRequestException exception) when (exception.HttpRequestError == HttpRequestError.SecureConnectionError)
        {
            return new SendObservation(SendOutcome.TlsFailure);
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException)
        {
            return new SendObservation(SendOutcome.NoResponse);
        }
    }
}
