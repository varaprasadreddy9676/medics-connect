using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using DeviceConnect.Plugin.Contracts.Parser.V1;

namespace DeviceConnect.Plugin.Sdk;

public static partial class ParserWire
{
    public const string ContractId = "dc.parser.v1";
    public const string MappingVersion = "1.0.0";
    public const int MaxPayloadBytes = 65_536;
    public const int MaxRpcBytes = 131_072;
    public const int MaxReplyBytes = 16_384;
    public const int MaxConcurrency = 4;
    public static readonly TimeSpan ParseDeadline = TimeSpan.FromSeconds(2);
    public static readonly TimeSpan HandshakeDeadline = TimeSpan.FromSeconds(5);

    [GeneratedRegex(@"\A[0-9a-f]{64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex DigestPattern();
    [GeneratedRegex(@"\A[a-z0-9][a-z0-9.-]{0,63}\z", RegexOptions.CultureInvariant)]
    private static partial Regex PluginIdPattern();
    [GeneratedRegex(@"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\z", RegexOptions.CultureInvariant)]
    private static partial Regex VersionPattern();
    [GeneratedRegex(@"\ADC1\|MID=(?<mid>[A-Z0-9._-]{1,64})\|CTX=(?<ctx>[A-Za-z0-9._-]{0,64})\|R=(?<right>[0-9]{1,6}(?:\.[0-9]{1,6})?)\|L=(?<left>[0-9]{1,6}(?:\.[0-9]{1,6})?)\n\z", RegexOptions.CultureInvariant)]
    private static partial Regex FramePattern();

    public static bool IsDigest(string value) => DigestPattern().IsMatch(value);
    public static bool IsPluginId(string value) => PluginIdPattern().IsMatch(value);
    public static bool IsVersion(string value) => VersionPattern().IsMatch(value);
    public static string Sha256(ReadOnlySpan<byte> value) =>
        Convert.ToHexStringLower(SHA256.HashData(value));

    public static bool IsRequestIntact(ParseRequest request) =>
        IsCanonicalId(request.AttemptId) && IsCanonicalId(request.RawId) &&
        IsDigest(request.ProfileLockSha256) && IsDigest(request.PayloadSha256) &&
        request.Payload.Length is > 0 and <= MaxPayloadBytes &&
        request.PayloadSha256 == Sha256(request.Payload.Span);

    private static bool IsCanonicalId(string value) =>
        Guid.TryParseExact(value, "D", out var id) && id != Guid.Empty && id.ToString("D") == value;

    public static ReferenceFrame? ReadReferenceFrame(ReadOnlySpan<byte> payload)
    {
        if (payload.Length is 0 or > MaxPayloadBytes || payload.ContainsAnyInRange((byte)128, byte.MaxValue))
            return null;

        var match = FramePattern().Match(Encoding.ASCII.GetString(payload));
        return match.Success
            ? new ReferenceFrame(match.Groups["mid"].Value, match.Groups["ctx"].Value,
                match.Groups["right"].Value, match.Groups["left"].Value)
            : null;
    }

    public static void ValidateReply(ParseRequest request, ParseReply reply, string? expectedSourceMessageId)
    {
        if (reply.CalculateSize() > MaxReplyBytes || reply.AttemptId != request.AttemptId ||
            reply.RawId != request.RawId || reply.PayloadSha256 != request.PayloadSha256 ||
            reply.Status is < ParseStatus.Parsed or > ParseStatus.SecurityRejected ||
            reply.Warnings.Count > 1 || reply.Warnings.Any(warning => !warning.Blocking))
            throw new ParserProtocolException("PARSER_RESPONSE_INVALID");

        if (reply.Status != ParseStatus.Parsed)
        {
            if (reply.Fields.Count != 0 || reply.SourceMessageId.Length != 0 ||
                reply.SourceContextIdentifier.Length != 0 || reply.SourceStatus.Length != 0 ||
                reply.Warnings.Any(warning => reply.Status != ParseStatus.InvalidInput ||
                    warning is not { Code: "UNRECOGNIZED_FRAME", SourceField: "" }))
                throw new ParserProtocolException("PARSER_RESPONSE_INVALID");
            return;
        }

        var frame = ReadReferenceFrame(request.Payload.Span);
        if (frame is null || reply.SourceStatus != "not-supplied" ||
            reply.SourceMessageId != expectedSourceMessageId || reply.SourceMessageId != frame.MessageId ||
            reply.SourceContextIdentifier != frame.ContextIdentifier || reply.Fields.Count != 2 ||
            !Matches(reply.Fields[0], "R", frame.Right) || !Matches(reply.Fields[1], "L", frame.Left) ||
            (frame.ContextIdentifier.Length == 0
                ? reply.Warnings.Count != 1 ||
                    reply.Warnings[0] is not { Code: "UNMATCHED_CONTEXT", SourceField: "CTX" }
                : reply.Warnings.Count != 0))
            throw new ParserProtocolException("PARSER_CANDIDATE_MISMATCH");
    }

    private static bool Matches(CandidateField field, string name, string lexeme) =>
        field.SourceField == name && field.ValueKind == "decimal" &&
        field.OriginalValue == lexeme && field.DecimalLexeme == lexeme;
}

public sealed record ReferenceFrame(string MessageId, string ContextIdentifier, string Right, string Left);

public sealed class ParserProtocolException(string code) : Exception(code);
