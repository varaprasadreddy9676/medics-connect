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
        using var request = new HttpRequestMessage(HttpMethod.Get, DirectDelivery.ResultPath(expected.ResultId, expected.Revision));
        var authorization = await tokens.GetAsync(cancellationToken);
        request.Headers.Authorization = authorization;
        using var response = await cloud.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            await tokens.InvalidateAsync(authorization, cancellationToken);
        }

        if (response.StatusCode != HttpStatusCode.OK || !IsJson(response.Content))
        {
            throw new HttpRequestException("The authorized exact result revision is unavailable.");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        var data = await PinnedHttps.ReadBoundedAsync(
            stream, response.Content.Headers.ContentLength, DirectDelivery.MaxResultBytes, cancellationToken);
        if (!DirectDelivery.IsExactEligibleRevision(data, expected))
        {
            throw new InvalidDataException("The received revision did not match the signed event.");
        }

        return data;
    }

    public async Task<ReceiptReport> ReportAsync(ReceiptWork entry, CancellationToken shutdown)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        var cancellationToken = timeout.Token;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, DirectDelivery.ReceiptPath)
            {
                Content = new ByteArrayContent(entry.Body),
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            var authorization = await tokens.GetAsync(cancellationToken);
            request.Headers.Authorization = authorization;
            using var response = await cloud.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (response.StatusCode is HttpStatusCode.OK or HttpStatusCode.Created)
            {
                if (!IsJson(response.Content))
                {
                    return new ReceiptReport(false, true, "INVALID_RECEIPT_CONFIRMATION");
                }

                await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
                var content = await PinnedHttps.ReadBoundedAsync(stream, response.Content.Headers.ContentLength, 4096,
                    cancellationToken);
                var receipt = JsonSerializer.Deserialize<AcceptedReceipt>(content, WireJson.Options);
                return receipt is not null && receipt.Matches(entry.Receipt)
                    ? new ReceiptReport(true, false)
                    : new ReceiptReport(false, true, "RECEIPT_CONFIRMATION_MISMATCH");
            }

            if (response.StatusCode == HttpStatusCode.Unauthorized)
            {
                await tokens.InvalidateAsync(authorization, cancellationToken);
                return new ReceiptReport(false, false, "RECEIPT_IDENTITY_REFRESH_REQUIRED");
            }

            if (response.StatusCode is HttpStatusCode.TooManyRequests or HttpStatusCode.RequestTimeout ||
                (int)response.StatusCode >= 500)
            {
                var retry = response.Headers.RetryAfter;
                return new ReceiptReport(false, false, "RECEIPT_SERVICE_TEMPORARILY_UNAVAILABLE",
                    retry?.Delta ?? (retry?.Date - clock.GetUtcNow()));
            }

            return new ReceiptReport(false, true, "RECEIPT_REFUSED");
        }
        catch (OperationCanceledException) when (!shutdown.IsCancellationRequested)
        {
            return new ReceiptReport(false, false, "RECEIPT_TIMEOUT");
        }
        catch (HttpRequestException exception) when (exception.HttpRequestError == HttpRequestError.SecureConnectionError)
        {
            return new ReceiptReport(false, true, "RECEIPT_TLS_FAILED");
        }
        catch (Exception exception) when (exception is InvalidDataException or JsonException)
        {
            return new ReceiptReport(false, true, "RECEIPT_RESPONSE_INVALID");
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException)
        {
            return new ReceiptReport(false, false, "RECEIPT_NO_RESPONSE");
        }
    }

    private static bool IsJson(HttpContent content) =>
        string.Equals(content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase);
}
