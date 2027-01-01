using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using DeviceConnect.Contracts;

namespace DeviceConnect.Delivery.Core;

public sealed record WebhookHeaders(string EventId, string AttemptId, string Timestamp, string KeyId, string Signature)
{
    public const string EventIdName = "X-DC-Event-Id";
    public const string AttemptIdName = "X-DC-Attempt-Id";
    public const string TimestampName = "X-DC-Timestamp";
    public const string KeyIdName = "X-DC-Key-Id";
    public const string SignatureName = "X-DC-Signature";

    public void Apply(HttpRequestMessage request)
    {
        request.Headers.Add(EventIdName, EventId);
        request.Headers.Add(AttemptIdName, AttemptId);
        request.Headers.Add(TimestampName, Timestamp);
        request.Headers.Add(KeyIdName, KeyId);
        request.Headers.Add(SignatureName, Signature);
    }
}

public static class WebhookSignature
{
    public static WebhookHeaders Sign(
        ReadOnlySpan<byte> body, string eventId, string attemptId, string keyId,
        ReadOnlySpan<byte> key, DateTimeOffset now)
    {
        if (!WireJson.IsId(eventId) || !WireJson.IsId(attemptId) || !IsKeyId(keyId) ||
            key.Length < 32 || body.IsEmpty || body.Length > DirectDelivery.MaxEventBytes)
        {
            throw new ArgumentException("The webhook signing input is invalid.");
        }

        var timestamp = DirectDelivery.UnixTime(now);
        var signature = Convert.ToHexStringLower(Compute(body, eventId, attemptId, timestamp, key));
        return new WebhookHeaders(eventId, attemptId, timestamp, keyId, $"v1={signature}");
    }

    public static bool Verify(
        ReadOnlySpan<byte> body, WebhookHeaders headers, string expectedKeyId, ReadOnlySpan<byte> key, DateTimeOffset now)
    {
        if (headers.KeyId != expectedKeyId || !IsKeyId(headers.KeyId) || key.Length < 32 ||
            body.IsEmpty || body.Length > DirectDelivery.MaxEventBytes ||
            !WireJson.IsId(headers.EventId) || !WireJson.IsId(headers.AttemptId) ||
            headers.Signature.Length != 67 || !headers.Signature.StartsWith("v1=", StringComparison.Ordinal))
        {
            return false;
        }

        var lowerBound = now.ToUnixTimeSeconds() - 300;
        var upperBound = now.ToUnixTimeSeconds() + 300;
        if (!long.TryParse(headers.Timestamp, NumberStyles.None, CultureInfo.InvariantCulture, out var timestamp) ||
            timestamp < lowerBound || timestamp > upperBound ||
            timestamp.ToString(CultureInfo.InvariantCulture) != headers.Timestamp ||
            !WireJson.IsDigest(headers.Signature[3..]))
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(
            Convert.FromHexString(headers.Signature[3..]),
            Compute(body, headers.EventId, headers.AttemptId, headers.Timestamp, key));
    }

    public static bool IsKeyId(string value) => value is { Length: > 0 and <= 64 } &&
        value.All(character => char.IsAsciiLetterOrDigit(character) || character is '_' or '-' or '.');

    private static byte[] Compute(
        ReadOnlySpan<byte> body, string eventId, string attemptId, string timestamp, ReadOnlySpan<byte> key)
    {
        var input = $"dc-v1\n{timestamp}\n{eventId}\n{attemptId}\n{WireJson.Sha256(body)}";
        return HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(input));
    }
}
