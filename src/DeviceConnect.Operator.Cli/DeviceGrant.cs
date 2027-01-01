using System.Net.Http.Headers;
using System.Text.Json;
using DeviceConnect.Delivery.Core;

internal sealed class DeviceGrant(HttpClient client, Uri issuer, string clientId)
{
    internal async Task<AuthenticationHeaderValue> AuthorizeAsync(CancellationToken ct, string? scope = null, TextWriter? instructions = null)
    {
        using var discovery = await GetAsync(new Uri(issuer.AbsoluteUri.TrimEnd('/') + "/.well-known/openid-configuration"), ct);
        if (ReadString(discovery.RootElement, "issuer") != issuer.AbsoluteUri.TrimEnd('/'))
            throw new InvalidDataException("The discovery document does not match the approved issuer.");

        var authorizeUri = Endpoint(discovery.RootElement, "device_authorization_endpoint");
        var tokenUri = Endpoint(discovery.RootElement, "token_endpoint");
        var authorizationFields = new Dictionary<string, string> { ["client_id"] = clientId };
        if (scope is not null)
            authorizationFields["scope"] = scope;
        using var authorize = await PostAsync(authorizeUri, authorizationFields, ct);
        if (!authorize.Success)
            throw new InvalidOperationException("Device authorization could not be started.");

        var deviceCode = ReadString(authorize.Body.RootElement, "device_code");
        var userCode = ReadString(authorize.Body.RootElement, "user_code");
        var browser = Endpoint(authorize.Body.RootElement, "verification_uri");
        var expires = ReadNumber(authorize.Body.RootElement, "expires_in", 1, 900);
        var interval = authorize.Body.RootElement.TryGetProperty("interval", out _)
            ? ReadNumber(authorize.Body.RootElement, "interval", 1, 60)
            : 5;
        (instructions ?? Console.Out).WriteLine($"Open {browser} and enter {userCode} to sign in to Device Connect.");

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(expires));
        while (true)
        {
            await Task.Delay(TimeSpan.FromSeconds(interval), deadline.Token);
            using var result = await PostAsync(tokenUri, new()
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["client_id"] = clientId,
                ["device_code"] = deviceCode
            }, deadline.Token);

            if (result.Success)
            {
                if (!string.Equals(ReadString(result.Body.RootElement, "token_type"), "Bearer", StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Unsupported authorization token type.");
                return new("Bearer", ReadString(result.Body.RootElement, "access_token", 8192));
            }

            switch (ReadString(result.Body.RootElement, "error"))
            {
                case "authorization_pending":
                    break;
                case "slow_down":
                    interval += 5;
                    break;
                default:
                    throw new InvalidOperationException("Device authorization expired or was denied.");
            }
        }
    }

    private Uri Endpoint(JsonElement json, string name)
    {
        var value = new Uri(ReadString(json, name), UriKind.Absolute);
        if (value.Scheme != "https" || !value.IdnHost.Equals(issuer.IdnHost, StringComparison.OrdinalIgnoreCase) ||
            value.Port != issuer.Port || value.UserInfo.Length != 0 || value.Fragment.Length != 0 ||
            value.Query.Length != 0 || !value.AbsolutePath.StartsWith(issuer.AbsolutePath.TrimEnd('/') + "/", StringComparison.Ordinal))
        {
            throw new InvalidDataException("OIDC endpoint is outside the approved issuer.");
        }
        return value;
    }

    private async Task<JsonDocument> GetAsync(Uri endpoint, CancellationToken ct)
    {
        using var response = await client.GetAsync(endpoint, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode)
            throw new InvalidOperationException("OIDC discovery is unavailable.");
        return await ReadAsync(response, ct);
    }

    private async Task<TokenReply> PostAsync(Uri endpoint, Dictionary<string, string> body, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint) { Content = new FormUrlEncodedContent(body) };
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        return new(response.IsSuccessStatusCode, await ReadAsync(response, ct));
    }

    private static async Task<JsonDocument> ReadAsync(HttpResponseMessage response, CancellationToken ct)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        return JsonDocument.Parse(await PinnedHttps.ReadBoundedAsync(stream, response.Content.Headers.ContentLength,
            64 * 1024, ct), new JsonDocumentOptions { AllowDuplicateProperties = false });
    }

    private static string ReadString(JsonElement json, string field, int limit = 1024) =>
        json.TryGetProperty(field, out var property) && property.ValueKind == JsonValueKind.String &&
        property.GetString() is { Length: > 0 } value && value.Length <= limit && !value.Any(char.IsControl)
            ? value : throw new InvalidDataException("Invalid OIDC response.");

    private static int ReadNumber(JsonElement json, string field, int minimum, int maximum) =>
        json.TryGetProperty(field, out var value) && value.TryGetInt32(out var number) && number >= minimum && number <= maximum
            ? number : throw new InvalidDataException("Invalid OIDC authorization timing.");

    private sealed record TokenReply(bool Success, JsonDocument Body) : IDisposable
    {
        public void Dispose() => Body.Dispose();
    }
}
