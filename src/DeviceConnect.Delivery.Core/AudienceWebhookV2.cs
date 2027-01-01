using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using DeviceConnect.Contracts;

namespace DeviceConnect.Delivery.Core;

public sealed record AudienceWebhookScopeV2(Guid TenantId, Guid FacilityId, Guid RouteId, Guid DestinationId)
{
    internal bool IsValid => TenantId != Guid.Empty && FacilityId != Guid.Empty && RouteId != Guid.Empty &&
        DestinationId != Guid.Empty;
}

public sealed record AudienceWebhookHeadersV2(AudienceWebhookScopeV2 Scope, string EventId, string AttemptId,
    string Timestamp, string KeyId, string Signature)
{
    public void Apply(HttpRequestMessage request)
    {
        request.Headers.Add("X-DC-Tenant-Id", Scope.TenantId.ToString("D"));
        request.Headers.Add("X-DC-Facility-Id", Scope.FacilityId.ToString("D"));
        request.Headers.Add("X-DC-Route-Id", Scope.RouteId.ToString("D"));
        request.Headers.Add("X-DC-Audience", Scope.DestinationId.ToString("D"));
        request.Headers.Add(WebhookHeaders.EventIdName, EventId);
        request.Headers.Add(WebhookHeaders.AttemptIdName, AttemptId);
        request.Headers.Add(WebhookHeaders.TimestampName, Timestamp);
        request.Headers.Add(WebhookHeaders.KeyIdName, KeyId);
        request.Headers.Add(WebhookHeaders.SignatureName, Signature);
    }
}

public static class AudienceWebhookV2
{
    public static AudienceWebhookHeadersV2 Sign(ReadOnlySpan<byte> body, AudienceWebhookScopeV2 scope,
        string eventId, string attemptId, string keyId, ReadOnlySpan<byte> key, DateTimeOffset now)
    {
        if (!Valid(body, scope, eventId, attemptId, keyId, key))
            throw new ArgumentException("Invalid route-bound webhook input.");
        var headers = new AudienceWebhookHeadersV2(scope, eventId, attemptId,
            now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), keyId, "");
        return headers with { Signature = "v2=" + Convert.ToHexStringLower(Compute(body, headers, key)) };
    }

    public static bool Verify(ReadOnlySpan<byte> body, AudienceWebhookHeadersV2 headers, AudienceWebhookScopeV2 expected,
        string activeKeyId, ReadOnlySpan<byte> key, DateTimeOffset now)
    {
        if (headers.Scope != expected || headers.KeyId != activeKeyId ||
            !Valid(body, headers.Scope, headers.EventId, headers.AttemptId, headers.KeyId, key) ||
            headers.Signature is not { Length: 67 } || !headers.Signature.StartsWith("v2=", StringComparison.Ordinal) ||
            !WireJson.IsDigest(headers.Signature[3..]) ||
            !long.TryParse(headers.Timestamp, NumberStyles.None, CultureInfo.InvariantCulture, out var timestamp) ||
            headers.Timestamp != timestamp.ToString(CultureInfo.InvariantCulture))
            return false;

        var seconds = now.ToUnixTimeSeconds();
        return timestamp >= seconds - 300 && timestamp <= seconds + 300 &&
            CryptographicOperations.FixedTimeEquals(Convert.FromHexString(headers.Signature[3..]), Compute(body, headers, key));
    }

    private static bool Valid(ReadOnlySpan<byte> body, AudienceWebhookScopeV2 scope, string eventId, string attemptId,
        string keyId, ReadOnlySpan<byte> key) => scope is { IsValid: true } && WireJson.IsId(eventId) &&
        WireJson.IsId(attemptId) && WebhookSignature.IsKeyId(keyId) && key.Length >= 32 && body.Length is > 0 &&
        body.Length <= DirectDelivery.MaxEventBytes;

    private static byte[] Compute(ReadOnlySpan<byte> body, AudienceWebhookHeadersV2 headers, ReadOnlySpan<byte> key)
    {
        var scope = headers.Scope;
        var input = FormattableString.Invariant(
            $"dc-v2\n{scope.TenantId:D}\n{scope.FacilityId:D}\n{scope.RouteId:D}\n{scope.DestinationId:D}\n{headers.KeyId}\n{headers.Timestamp}\n{headers.EventId}\n{headers.AttemptId}\n{WireJson.Sha256(body)}");
        return HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(input));
    }
}
