using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.Capture;

public sealed record CaptureQueueItemV2(Guid CommandId, int Version, string State, byte[] Content, byte[] DetachedCms);
public sealed record CaptureGatewayStatusV2(Guid CommandId, int Version, string State);

public sealed class CaptureGatewayClient
{
    private const string BasePath = "/api/v2/edge/capture/";
    private const int QueueResponseLimit = 2_097_152;
    private const int ActionResponseLimit = 8192;
    private readonly HttpClient authorizedClient;
    private readonly Uri origin;

    public CaptureGatewayClient(HttpClient authorizedClient, Uri httpsOrigin)
    {
        if (!httpsOrigin.IsAbsoluteUri || httpsOrigin.Scheme != Uri.UriSchemeHttps || httpsOrigin.AbsolutePath != "/" ||
            httpsOrigin.UserInfo.Length != 0 || httpsOrigin.Query.Length != 0 || httpsOrigin.Fragment.Length != 0)
        {
            throw new ArgumentException("The capture gateway requires a pinned mutually authenticated HTTPS origin.");
        }

        this.authorizedClient = authorizedClient;
        origin = httpsOrigin;
    }

    public async Task<bool> RegisterAsync(CaptureSessionV2 session, CancellationToken cancellationToken)
    {
        if (!session.IsValid())
        {
            throw new ArgumentException("The capture session registration is invalid.", nameof(session));
        }

        using var request = JsonRequest(HttpMethod.Post, BasePath + "sessions", session);
        using var response = await authorizedClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        return response.StatusCode == HttpStatusCode.NoContent;
    }

    public async Task<IReadOnlyList<CaptureQueueItemV2>> ReadQueueAsync(Guid sessionId, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(origin, $"{BasePath}sessions/{sessionId:D}/commands"));
        using var response = await authorizedClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw new HttpRequestException("The authorized capture queue is unavailable.", null, response.StatusCode);
        }

        var queue = await ReadJsonAsync<CaptureQueueItemV2[]>(response, QueueResponseLimit, cancellationToken);
        if (queue is null || queue.Length > 32 || queue.Any(row => row is null || row.CommandId == Guid.Empty || row.Version <= 0 ||
            row.State is not ("REQUESTED" or "ACCEPTED" or "ARMED") || row.Content is not { Length: > 0 and <= 8192 } ||
            row.DetachedCms is not { Length: >= 256 and <= 32768 }))
        {
            throw new InvalidDataException("The reference capture queue crossed its bounds.");
        }

        return queue;
    }

    public async Task<CaptureGatewayStatusV2?> ReportAsync(Guid commandId, CaptureStatusV2 report, CancellationToken cancellationToken)
    {
        if (commandId == Guid.Empty || !report.IsValid())
        {
            throw new ArgumentException("The capture status request is invalid.", nameof(report));
        }

        using var request = JsonRequest(HttpMethod.Post, $"{BasePath}commands/{commandId:D}/status", report);
        using var response = await authorizedClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            return null;
        }

        var outcome = await ReadJsonAsync<CaptureGatewayStatusV2>(response, ActionResponseLimit, cancellationToken);
        return outcome is not null && outcome.CommandId == commandId && outcome.Version == report.ExpectedVersion + 1 &&
            outcome.State == report.State ? outcome : throw new InvalidDataException("The capture status reply does not match the exact request.");
    }

    public async Task<CaptureEvidenceReceiptV2?> SubmitAsync(PendingCaptureEvidence pending, CancellationToken cancellationToken)
    {
        _ = pending.Evidence.Decode(pending.CommandId);
        var path = pending.CommandId is { } commandId ? $"{BasePath}commands/{commandId:D}/evidence" : BasePath + "unsolicited/evidence";
        using var request = JsonRequest(HttpMethod.Post, path, pending.Evidence);
        using var response = await authorizedClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (response.StatusCode is not (HttpStatusCode.OK or HttpStatusCode.Created))
        {
            return null;
        }

        var receipt = await ReadJsonAsync<CaptureEvidenceReceiptV2>(response, ActionResponseLimit, cancellationToken);
        return receipt is not null && receipt.Matches(pending.Evidence, pending.CommandId)
            ? receipt : throw new InvalidDataException("The capture receipt did not match the original durable evidence.");
    }

    private HttpRequestMessage JsonRequest<T>(HttpMethod method, string relative, T body) => new(method, new Uri(origin, relative))
    {
        Content = JsonContent.Create(body, options: WireJson.Options),
    };

    private static async Task<T?> ReadJsonAsync<T>(HttpResponseMessage response, int responseLimit, CancellationToken cancellationToken)
    {
        if (!string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            response.Content.Headers.ContentLength > responseLimit)
        {
            throw new InvalidDataException("The capture response has an invalid type or size.");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        var buffer = new byte[responseLimit + 1];
        var length = await stream.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken);
        if (length > responseLimit)
        {
            throw new InvalidDataException("The capture response exceeded its bound.");
        }

        return JsonSerializer.Deserialize<T>(buffer.AsSpan(0, length), WireJson.Options);
    }
}
