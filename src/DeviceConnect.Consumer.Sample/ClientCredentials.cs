using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using DeviceConnect.Delivery.Core;

namespace DeviceConnect.Consumer.Sample;

public sealed class ClientCredentials(
    HttpClient client, Uri endpoint, string clientId, string secret, TimeProvider clock) : IDisposable
{
    private readonly SemaphoreSlim mutex = new(1);
    private string? accessToken;
    private DateTimeOffset expiresAt;

    public static bool IsKeycloakEndpoint(Uri endpoint) =>
        endpoint.IsAbsoluteUri && endpoint.Scheme == Uri.UriSchemeHttps && endpoint.UserInfo.Length == 0 &&
        endpoint.Query.Length == 0 && endpoint.Fragment.Length == 0 &&
        Regex.IsMatch(endpoint.AbsolutePath, @"\A/realms/[A-Za-z0-9._-]{1,64}/protocol/openid-connect/token\z",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public async Task<AuthenticationHeaderValue> GetAsync(CancellationToken cancellationToken)
    {
        await mutex.WaitAsync(cancellationToken);
        try
        {
            if (accessToken is not null && expiresAt > clock.GetUtcNow())
            {
                return new AuthenticationHeaderValue("Bearer", accessToken);
            }

            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["grant_type"] = "client_credentials",
                    ["client_id"] = clientId,
                    ["client_secret"] = secret,
                }),
            };
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                throw new HttpRequestException("Synthetic consumer identity is not currently authorized.");
            }

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
            var body = await PinnedHttps.ReadBoundedAsync(stream, response.Content.Headers.ContentLength, 16_384, cancellationToken);
            using var token = JsonDocument.Parse(body, new JsonDocumentOptions { AllowDuplicateProperties = false });
            var document = token.RootElement;
            if (document.ValueKind != JsonValueKind.Object ||
                !string.Equals(DirectDelivery.ReadString(document, "token_type"), "Bearer", StringComparison.OrdinalIgnoreCase) ||
                DirectDelivery.ReadString(document, "access_token") is not { Length: > 0 and <= 8192 } issued ||
                !Regex.IsMatch(issued, @"\A[A-Za-z0-9._~-]+\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking) ||
                !document.TryGetProperty("expires_in", out var lifetime) || lifetime.ValueKind != JsonValueKind.Number ||
                !lifetime.TryGetInt32(out var seconds) || seconds is < 1 or > 3600)
            {
                throw new InvalidDataException("The synthetic consumer token response is invalid.");
            }

            accessToken = issued;
            expiresAt = clock.GetUtcNow().AddSeconds(Math.Max(1, seconds - 15));
            return new AuthenticationHeaderValue("Bearer", accessToken);
        }
        finally
        {
            mutex.Release();
        }
    }

    public async Task InvalidateAsync(AuthenticationHeaderValue authorization, CancellationToken cancellationToken)
    {
        await mutex.WaitAsync(cancellationToken);
        try
        {
            if (authorization.Parameter == accessToken)
            {
                accessToken = null;
                expiresAt = DateTimeOffset.MinValue;
            }
        }
        finally
        {
            mutex.Release();
        }
    }

    public void Dispose() => mutex.Dispose();
}
