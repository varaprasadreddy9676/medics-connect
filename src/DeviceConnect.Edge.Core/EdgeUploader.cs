using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Edge.Core;

public sealed class EdgeUploader
{
    private const int ResponseLimit = 4096;
    private readonly HttpClient http;
    private readonly Uri uploadUri;
    private readonly EdgeJournal journal;

    public EdgeUploader(HttpClient http, Uri server, EdgeJournal journal)
    {
        if (!server.IsAbsoluteUri || server.Scheme != Uri.UriSchemeHttps ||
            server.UserInfo.Length != 0 || server.Query.Length != 0 || server.Fragment.Length != 0 ||
            server.AbsolutePath != "/")
        {
            throw new ArgumentException("The edge uplink requires an HTTPS origin.", nameof(server));
        }

        this.http = http;
        this.journal = journal;
        uploadUri = new Uri(server, "/api/v1/edge/raw-records");
    }

    public async Task RunAsync(Action<string>? report, CancellationToken cancellationToken)
    {
        var delaySeconds = 1;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            TimeSpan? retryAfter = null;
            try
            {
                if (journal.ReadUploadHold() is { } hold)
                {
                    report?.Invoke(hold);
                    return;
                }

                var head = journal.ReadPending();
                if (head is null)
                {
                    delaySeconds = 1;
                    await Task.Delay(TimeSpan.FromMilliseconds(250), cancellationToken);
                    continue;
                }

                var result = await SubmitAsync(head, cancellationToken);
                if (result.Receipt is not null && journal.RecordReceipt(result.Receipt))
                {
                    delaySeconds = 1;
                    continue;
                }

                if (result.Receipt is not null || result.Permanent)
                {
                    var code = result.Receipt is null ? result.Code : "RECEIPT_MISMATCH";
                    if (journal.HoldUpload(head.RawId, code))
                    {
                        report?.Invoke(code);
                        return;
                    }

                    continue;
                }

                report?.Invoke(result.Code);
                retryAfter = result.RetryAfter;
            }
            catch (Exception exception) when (exception is CryptographicException or InvalidDataException or JsonException or WireException)
            {
                report?.Invoke("JOURNAL_INTEGRITY");
                return;
            }
            catch (SqliteException)
            {
                report?.Invoke("JOURNAL_TEMPORARILY_UNAVAILABLE");
            }

            var jitter = TimeSpan.FromSeconds(delaySeconds * Random.Shared.NextDouble());
            var delay = retryAfter > jitter ? retryAfter.Value : jitter;
            while (delay > TimeSpan.FromDays(1))
            {
                await Task.Delay(TimeSpan.FromDays(1), cancellationToken);
                delay -= TimeSpan.FromDays(1);
            }

            await Task.Delay(delay, cancellationToken);
            delaySeconds = Math.Min(delaySeconds * 2, 60);
        }
    }

    private async Task<UploadResult> SubmitAsync(RawEnvelope envelope, CancellationToken shutdown)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));

        using var request = new HttpRequestMessage(HttpMethod.Post, uploadUri);
        request.Content = JsonContent.Create(envelope, options: WireJson.Options);
        try
        {
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (response.StatusCode is HttpStatusCode.OK or HttpStatusCode.Created)
            {
                if (!string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase))
                {
                    return Permanent("RECEIPT_CONTENT_TYPE");
                }

                try
                {
                    var receipt = await ReadReceiptAsync(response.Content, timeout.Token);
                    return receipt is null ? Permanent("INVALID_RECEIPT") : new(receipt, "", false, null);
                }
                catch (JsonException)
                {
                    return Permanent("INVALID_RECEIPT");
                }
            }

            if (response.StatusCode == HttpStatusCode.TooManyRequests || (int)response.StatusCode >= 500)
            {
                var header = response.Headers.RetryAfter;
                var wait = header?.Delta ?? (header?.Date - DateTimeOffset.UtcNow);
                return new UploadResult(null, response.StatusCode == HttpStatusCode.TooManyRequests ?
                    "RATE_LIMITED" : "CLOUD_TEMPORARILY_UNAVAILABLE", false, wait);
            }

            return Permanent(await ReadRefusalCodeAsync(response, timeout.Token));
        }
        catch (OperationCanceledException) when (!shutdown.IsCancellationRequested)
        {
            return new UploadResult(null, "CLOUD_TIMEOUT", false, null);
        }
        catch (HttpRequestException exception) when (exception.HttpRequestError == HttpRequestError.SecureConnectionError)
        {
            return Permanent("TLS_AUTHENTICATION_FAILED");
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException)
        {
            return new UploadResult(null, "CLOUD_NO_RESPONSE", false, null);
        }
    }

    private static async Task<RawReceipt?> ReadReceiptAsync(HttpContent content, CancellationToken cancellationToken)
    {
        var bytes = await ReadBoundedAsync(content, cancellationToken);
        return bytes.IsEmpty ? null : JsonSerializer.Deserialize<RawReceipt>(bytes.Span, WireJson.Options);
    }

    private static async Task<string> ReadRefusalCodeAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var defaultCode = response.StatusCode switch
        {
            HttpStatusCode.BadRequest => "INVALID_ENVELOPE",
            HttpStatusCode.Unauthorized => "INVALID_IDENTITY",
            HttpStatusCode.Forbidden => "ASSIGNMENT_FORBIDDEN",
            HttpStatusCode.Conflict => "LANE_CONFLICT",
            HttpStatusCode.RequestEntityTooLarge => "PAYLOAD_TOO_LARGE",
            HttpStatusCode.UnsupportedMediaType => "MEDIA_TYPE_NOT_SUPPORTED",
            HttpStatusCode.UnprocessableEntity => "DATA_INTEGRITY_REFUSAL",
            _ => "UNEXPECTED_CLOUD_STATUS",
        };

        if (response.Content.Headers.ContentType?.MediaType != "application/problem+json")
        {
            return defaultCode;
        }

        try
        {
            var bytes = await ReadBoundedAsync(response.Content, cancellationToken);
            if (!bytes.IsEmpty)
            {
                using var problem = JsonDocument.Parse(bytes);
                if (problem.RootElement.ValueKind == JsonValueKind.Object &&
                    problem.RootElement.TryGetProperty("code", out var field) && field.ValueKind == JsonValueKind.String)
                {
                    var code = field.GetString();
                    return (response.StatusCode, code) switch
                    {
                        (HttpStatusCode.BadRequest, "UNSUPPORTED_SCHEMA") => code,
                        (HttpStatusCode.Conflict, "RAW_ID_CONFLICT" or "SEQUENCE_CONFLICT" or "SEQUENCE_GAP" or "STALE_GENERATION") => code,
                        (HttpStatusCode.UnprocessableEntity, "HASH_OR_LENGTH_MISMATCH" or "PROFILE_LOCK_MISMATCH") => code,
                        _ => defaultCode,
                    };
                }
            }
        }
        catch (Exception exception) when (exception is JsonException or IOException ||
            (exception is OperationCanceledException && cancellationToken.IsCancellationRequested))
        {
            // The authenticated HTTP refusal is conclusive even if its optional safe detail is unavailable.
        }

        return defaultCode;
    }

    private static async Task<ReadOnlyMemory<byte>> ReadBoundedAsync(HttpContent content, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength > ResponseLimit)
        {
            return ReadOnlyMemory<byte>.Empty;
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken);
        var bytes = new byte[ResponseLimit + 1];
        var length = await stream.ReadAtLeastAsync(bytes, bytes.Length, throwOnEndOfStream: false, cancellationToken);
        return length > ResponseLimit ? ReadOnlyMemory<byte>.Empty : bytes.AsMemory(0, length);
    }

    private static UploadResult Permanent(string code) => new(null, code, true, null);

    private sealed record UploadResult(RawReceipt? Receipt, string Code, bool Permanent, TimeSpan? RetryAfter);
}
