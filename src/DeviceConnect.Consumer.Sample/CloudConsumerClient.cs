using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;

namespace DeviceConnect.Consumer.Sample;

public sealed class CloudConsumerClient(HttpClient cloud, ClientCredentials tokens, TimeProvider clock)
{
    public async Task<byte[]> ReadRevisionAsync(EventData expected, CancellationToken cancellationToken)
    {
        var data = await ReadRevisionBytesAsync(DirectDelivery.ResultPath(expected.ResultId, expected.Revision),
            DirectDelivery.MaxResultBytes, cancellationToken);
        if (!DirectDelivery.IsExactEligibleRevision(data, expected))
            throw new InvalidDataException("The received revision did not match the signed event.");
        return data;
    }

    internal Task<byte[]> ReadCaptureRevisionAsync(CanonicalCaptureEventV2 expected, CancellationToken cancellationToken) =>
        ReadRevisionBytesAsync(CanonicalCaptureEventV2.PathFor(expected.ResultId, expected.Revision),
            CanonicalCaptureEventV2.MaxRepresentationBytes, cancellationToken);

    private async Task<byte[]> ReadRevisionBytesAsync(string path, int limit, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        var authorization = await tokens.GetAsync(cancellationToken);
        request.Headers.Authorization = authorization;
        using var response = await cloud.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (response.StatusCode == HttpStatusCode.Unauthorized)
            await tokens.InvalidateAsync(authorization, cancellationToken);
        if (response.StatusCode != HttpStatusCode.OK || !IsJson(response.Content))
            throw new HttpRequestException("The authorized exact result revision is unavailable.");

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        return await PinnedHttps.ReadBoundedAsync(stream, response.Content.Headers.ContentLength, limit, cancellationToken);
    }

    public async Task<ReceiptReport> ReportAsync(ReceiptWork entry, CancellationToken shutdown)
    {
        var result = await ReportExactAsync<AcceptedReceipt>(DirectDelivery.ReceiptPath, entry.Body,
            receipt => receipt.Matches(entry.Receipt), shutdown);
        return result.Report;
    }

    internal Task<(ReceiptReport Report, DirectCaptureReceiptAcceptanceV2? Acceptance)> ReportCaptureReceiptAsync(
        Guid eventId, Guid receiptId, byte[] proof, CancellationToken shutdown)
    {
        var digest = WireJson.Sha256(proof);
        return ReportExactAsync<DirectCaptureReceiptAcceptanceV2>(
            $"/api/v2/direct-capture/events/{eventId:D}/application-receipt", proof,
            receipt => receipt is { SchemaVersion: "2.0", State: "APPLICATION_RECEIPT_RECORDED" } &&
                receipt.EventId == eventId && receipt.ApplicationReceiptId == receiptId && receipt.CloudAcceptanceId != Guid.Empty &&
                receipt.AuthenticatedEvidenceSha256 == digest && WireJson.IsUtc(receipt.CloudAcceptedAtUtc), shutdown);
    }

    private async Task<(ReceiptReport Report, T? Acceptance)> ReportExactAsync<T>(string path, byte[] body,
        Func<T, bool> confirm, CancellationToken shutdown) where T : class
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        var cancellationToken = timeout.Token;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path)
            {
                Content = new ByteArrayContent(body),
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            var authorization = await tokens.GetAsync(cancellationToken);
            request.Headers.Authorization = authorization;
            using var response = await cloud.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (response.StatusCode is HttpStatusCode.OK or HttpStatusCode.Created)
            {
                if (!IsJson(response.Content))
                {
                    return (new ReceiptReport(false, true, "INVALID_RECEIPT_CONFIRMATION"), null);
                }

                await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
                var content = await PinnedHttps.ReadBoundedAsync(stream, response.Content.Headers.ContentLength, 4096,
                    cancellationToken);
                var receipt = JsonSerializer.Deserialize<T>(content, WireJson.Options);
                return receipt is not null && confirm(receipt)
                    ? (new ReceiptReport(true, false), receipt)
                    : (new ReceiptReport(false, true, "RECEIPT_CONFIRMATION_MISMATCH"), null);
            }

            if (response.StatusCode == HttpStatusCode.Unauthorized)
            {
                await tokens.InvalidateAsync(authorization, cancellationToken);
                return (new ReceiptReport(false, false, "RECEIPT_IDENTITY_REFRESH_REQUIRED"), null);
            }

            if (response.StatusCode is HttpStatusCode.TooManyRequests or HttpStatusCode.RequestTimeout ||
                (int)response.StatusCode >= 500)
            {
                var retry = response.Headers.RetryAfter;
                return (new ReceiptReport(false, false, "RECEIPT_SERVICE_TEMPORARILY_UNAVAILABLE",
                    retry?.Delta ?? (retry?.Date - clock.GetUtcNow())), null);
            }

            return (new ReceiptReport(false, true, "RECEIPT_REFUSED"), null);
        }
        catch (OperationCanceledException) when (!shutdown.IsCancellationRequested)
        {
            return (new ReceiptReport(false, false, "RECEIPT_TIMEOUT"), null);
        }
        catch (HttpRequestException exception) when (exception.HttpRequestError == HttpRequestError.SecureConnectionError)
        {
            return (new ReceiptReport(false, true, "RECEIPT_TLS_FAILED"), null);
        }
        catch (Exception exception) when (exception is InvalidDataException or JsonException)
        {
            return (new ReceiptReport(false, true, "RECEIPT_RESPONSE_INVALID"), null);
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException)
        {
            return (new ReceiptReport(false, false, "RECEIPT_NO_RESPONSE"), null);
        }
    }

    private static bool IsJson(HttpContent content) =>
        string.Equals(content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase);
}
