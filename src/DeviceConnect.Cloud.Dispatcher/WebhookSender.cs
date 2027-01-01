using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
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

        try
        {
            var outgoing = DirectDelivery.ReadEvent(lease.Body);
            if (outgoing.Id != lease.EventId.ToString("D") || outgoing.Data.ResultId != lease.ResultId.ToString("D") ||
                outgoing.Data.Revision != lease.Revision || outgoing.Type != lease.EventType)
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
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(origin, DirectDelivery.EventPath))
        {
            Content = new ByteArrayContent(lease.Body),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        var headers = WebhookSignature.Sign(lease.Body, lease.EventId.ToString("D"),
            lease.AttemptId.ToString("D"), keyId, key, clock.GetUtcNow());
        headers.Apply(request);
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
