using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace DeviceConnect.Contracts;

public static partial class WireJson
{
    public const int MaxEnvelopeBytes = 102_400;
    public const int MaxPayloadBytes = 65_536;
    public const string UtcFormat = "yyyy-MM-dd'T'HH:mm:ss.fff'Z'";

    public static JsonSerializerOptions Options { get; } = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        NumberHandling = JsonNumberHandling.Strict,
        RespectRequiredConstructorParameters = true
    };

    public static string Utc(DateTimeOffset timestamp) =>
        timestamp.ToUniversalTime().ToString(UtcFormat, CultureInfo.InvariantCulture);

    public static string Sha256(ReadOnlySpan<byte> bytes) =>
        Convert.ToHexStringLower(SHA256.HashData(bytes));

    public static bool IsUtc(string? text) =>
        DateTimeOffset.TryParseExact(text, UtcFormat, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal, out _);

    public static bool IsId(string? text) =>
        Guid.TryParseExact(text, "D", out var guid) && guid != Guid.Empty && text == guid.ToString("D");

    public static bool IsDigest(string? text) => text is not null && Digest().IsMatch(text);

    public static bool IsSourceMessageId(string? text) => text is not null && SourceId().IsMatch(text);

    public static bool IsLaneInteger(string? text) =>
        text is { Length: > 0 and <= 19 } && text[0] is >= '1' and <= '9' &&
        long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out _);

    [GeneratedRegex(@"\A[0-9a-f]{64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Digest();

    [GeneratedRegex(@"\A[A-Z0-9._-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SourceId();
}
