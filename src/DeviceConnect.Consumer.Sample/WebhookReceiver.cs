using System.Net.Http.Headers;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Consumer.Sample;

public sealed class WebhookReceiver(
    ConsumerJournal journal, CloudConsumerClient cloud, IReadOnlyDictionary<string, byte[]> keys, TimeProvider clock)
{
    public async Task<IResult> ReceiveAsync(HttpRequest request, CancellationToken shutdown)
    {
        if (!MediaTypeHeaderValue.TryParse(request.ContentType, out var contentType) ||
            !string.Equals(contentType.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            (contentType.CharSet is not null && !string.Equals(contentType.CharSet, "utf-8", StringComparison.OrdinalIgnoreCase)) ||
            (request.Headers.TryGetValue("Content-Encoding", out var encoding) && encoding != "identity"))
        {
            return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
        }

        var headers = ReadHeaders(request);
        if (headers is null || !keys.TryGetValue(headers.KeyId, out var key))
        {
            return Results.Unauthorized();
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        var cancellationToken = deadline.Token;
        byte[] body;
        try
        {
            body = await PinnedHttps.ReadBoundedAsync(request.Body, request.ContentLength,
                DirectDelivery.MaxEventBytes, cancellationToken);
        }
        catch (InvalidDataException)
        {
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }
        catch (OperationCanceledException) when (!shutdown.IsCancellationRequested)
        {
            return Results.StatusCode(StatusCodes.Status408RequestTimeout);
        }

        if (!WebhookSignature.Verify(body, headers, headers.KeyId, key, clock.GetUtcNow()))
        {
            return Results.Unauthorized();
        }

        DirectEvent message;
        try
        {
            message = DirectDelivery.ReadEvent(body);
        }
        catch (Exception error) when (error is InvalidDataException or JsonException)
        {
            return Results.BadRequest();
        }

        if (message.Id != headers.EventId)
        {
            return Results.BadRequest();
        }

        var digest = WireJson.Sha256(body);
        try
        {
            var outcome = journal.RecordIncoming(message, digest, headers.AttemptId, body);
            if (outcome == ConsumerDisposition.RequiresRevision)
            {
                var reference = await cloud.ReadRevisionAsync(message.Data, cancellationToken);
                outcome = journal.RecordIncoming(message, digest, headers.AttemptId, body, reference);
            }

            return outcome switch
            {
                ConsumerDisposition.Committed or ConsumerDisposition.Duplicate => Results.NoContent(),
                ConsumerDisposition.TransportStaged => Results.StatusCode(StatusCodes.Status202Accepted),
                ConsumerDisposition.Conflict => Results.Conflict(),
                _ => Results.StatusCode(StatusCodes.Status503ServiceUnavailable),
            };
        }
        catch (OperationCanceledException) when (!shutdown.IsCancellationRequested)
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
        catch (Exception error) when (error is SqliteException or HttpRequestException or IOException or JsonException)
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }

    private static WebhookHeaders? ReadHeaders(HttpRequest request)
    {
        var eventId = Single(request, WebhookHeaders.EventIdName, 36);
        var attemptId = Single(request, WebhookHeaders.AttemptIdName, 36);
        var timestamp = Single(request, WebhookHeaders.TimestampName, 19);
        var keyId = Single(request, WebhookHeaders.KeyIdName, 64);
        var signature = Single(request, WebhookHeaders.SignatureName, 67);
        return eventId is not null && attemptId is not null && timestamp is not null &&
            keyId is not null && signature is not null
            ? new WebhookHeaders(eventId, attemptId, timestamp, keyId, signature)
            : null;
    }

    private static string? Single(HttpRequest request, string name, int max)
    {
        if (request.Headers.TryGetValue(name, out var values) && values.Count == 1 &&
            values[0] is { Length: > 0 } value && value.Length <= max)
        {
            return value;
        }

        return null;
    }
}
