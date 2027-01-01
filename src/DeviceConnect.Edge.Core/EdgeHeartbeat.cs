using System.Net;
using System.Net.Http.Json;
using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Edge.Core;

public sealed class EdgeHeartbeat
{
    public static TimeSpan Interval { get; } = TimeSpan.FromSeconds(20);
    private readonly HttpClient http;
    private readonly Uri endpoint;
    private readonly EdgeJournal journal;

    public EdgeHeartbeat(HttpClient http, Uri origin, EdgeJournal journal)
    {
        if (!origin.IsAbsoluteUri || origin.Scheme != Uri.UriSchemeHttps || origin.AbsolutePath != "/" ||
            origin.UserInfo.Length != 0 || origin.Query.Length != 0 || origin.Fragment.Length != 0)
        {
            throw new ArgumentException("The heartbeat requires an HTTPS origin.", nameof(origin));
        }

        this.http = http;
        this.journal = journal;
        endpoint = new Uri(origin, "/api/v1/edge/heartbeat");
    }

    public async Task RunAsync(Func<string> connectionState, Action<string>? report, CancellationToken shutdown)
    {
        using var timer = new PeriodicTimer(Interval);
        while (await timer.WaitForNextTickAsync(shutdown))
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
                {
                    Content = JsonContent.Create(CreateSample(connectionState()), options: WireJson.Options),
                };
                using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
                if (response.StatusCode != HttpStatusCode.NoContent)
                {
                    report?.Invoke("HEARTBEAT_REFUSED");
                    if ((int)response.StatusCode is >= 400 and < 500 && response.StatusCode != HttpStatusCode.TooManyRequests)
                    {
                        return;
                    }
                }
            }
            catch (HttpRequestException error) when (error.HttpRequestError == HttpRequestError.SecureConnectionError)
            {
                report?.Invoke("HEARTBEAT_TLS_FAILED");
                return;
            }
            catch (OperationCanceledException) when (!shutdown.IsCancellationRequested)
            {
                report?.Invoke("HEARTBEAT_TIMEOUT");
            }
            catch (Exception error) when (error is SqliteException or HttpRequestException or IOException)
            {
                report?.Invoke("HEARTBEAT_UNAVAILABLE");
            }
        }
    }

    public GatewayHeartbeat CreateSample(string connectionState)
    {
        var status = journal.GetStatus();
        var normalizedState = connectionState is "CONNECTED" or "DISCONNECTED" ? connectionState : "UNKNOWN";
        var error = status.LastErrorCode;
        var safeError = error is { Length: > 0 and <= 48 } && error[0] is >= 'A' and <= 'Z' &&
            error.All(character => character is >= 'A' and <= 'Z' or >= '0' and <= '9' or '_') ? error : null;
        var version = typeof(EdgeHeartbeat).Assembly.GetName().Version?.ToString() ?? "1.0";
        return new GatewayHeartbeat(journal.Lane.GatewayId.ToString("D"), version, WireJson.Utc(DateTimeOffset.UtcNow),
            status.PendingCount, status.PendingBytes, status.OldestPendingAgeSeconds, status.AvailableSpoolBytes,
            [new AssignmentHeartbeat(journal.Lane.AssignmentId.ToString("D"), journal.Lane.GenerationText,
                normalizedState, status.PendingCount, status.LastReceiptAtUtc, safeError)]);
    }
}
