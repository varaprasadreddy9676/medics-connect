using System.Security.Cryptography;
using System.Text.RegularExpressions;
using DeviceConnect.Contracts;
using DeviceConnect.Plugin.Contracts.Capture.V2;
using Google.Protobuf;

namespace DeviceConnect.Plugin.CaptureSdk;

public static partial class CaptureProtocol
{
    public const string ContractId = "dc.parser.capture.v2";
    public const string PluginId = "dc.parser.sim-capture";
    public const string MappingVersion = "2.0.0";
    public const string Capability = "parse-capture";
    public const int MaxWireBytes = 16 * 1024;
    public const int MaxConcurrency = 4;
    public const int MaxPayloadBytes = ReferenceCaptureFrameV2.MaximumBytes;
    public static readonly TimeSpan HandshakeDeadline = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan ParseDeadline = TimeSpan.FromSeconds(2);

    [GeneratedRegex(@"\A2\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\z", RegexOptions.CultureInvariant)]
    private static partial Regex PackageVersionPattern();

    public static bool IsPackageVersion(string? value) => value is not null && PackageVersionPattern().IsMatch(value);

    public static bool IsIntact(ParseRequest input) =>
        WireJson.IsId(input.AttemptId) && WireJson.IsId(input.RawId) &&
        WireJson.IsDigest(input.ProfileLockSha256) && WireJson.IsDigest(input.PayloadSha256) &&
        input.Payload.Length is > 0 and <= MaxPayloadBytes &&
        WireJson.Sha256(input.Payload.Span) == input.PayloadSha256;

    public static CaptureCandidate CandidateFromFrame(ReferenceCaptureFrameV2 frame) => new()
    {
        Mode = frame.Mode,
        SourceMessageId = frame.SourceMessageId,
        CommandId = frame.CommandId?.ToString("D") ?? "",
        DeviceSessionId = frame.DeviceSessionId.ToString("D"),
        ContextId = frame.ContextId.ToString("D"),
        IssuanceId = frame.IssuanceId.ToString("D"),
        ContextVersion = frame.ContextVersion,
        CorrelationSha256 = frame.CorrelationSha256,
        SourceStatus = frame.SourceStatus,
        RightLexeme = frame.RightLexeme,
        LeftLexeme = frame.LeftLexeme
    };

    public static void ValidateReply(ParseRequest request, ParseReply reply, ReferenceCaptureFrameV2 original)
    {
        if (reply.CalculateSize() > MaxWireBytes || reply.AttemptId != request.AttemptId ||
            reply.RawId != request.RawId || reply.PayloadSha256 != request.PayloadSha256 ||
            reply.Outcome is < ParseOutcome.Parsed or > ParseOutcome.SecurityRejected)
            throw new CaptureParserProtocolException("CAPTURE_PARSER_RESPONSE_INVALID");

        if (reply.Outcome == ParseOutcome.Parsed)
        {
            if (!CandidateFromFrame(original).Equals(reply.Candidate))
                throw new CaptureParserProtocolException("CAPTURE_PARSER_EVIDENCE_MISMATCH");
        }
        else if (reply.Candidate is not null)
        {
            throw new CaptureParserProtocolException("CAPTURE_PARSER_RESPONSE_INVALID");
        }
    }
}

public sealed class CaptureParserProtocolException(string code) : Exception(code)
{
    public string Code { get; } = code;
}

public sealed class CaptureParserIdentity
{
    private readonly ByteString nonce;
    public string PackageVersion { get; }
    public string ManifestSha256 { get; }

    public CaptureParserIdentity(string version, string manifestSha256, ReadOnlySpan<byte> launchNonce)
    {
        if (!CaptureProtocol.IsPackageVersion(version) || !WireJson.IsDigest(manifestSha256) || launchNonce.Length != 32)
            throw new ArgumentException("Invalid capture parser deployment identity.");

        PackageVersion = version;
        ManifestSha256 = manifestSha256;
        nonce = ByteString.CopyFrom(launchNonce);
    }

    internal HandshakeRequest Challenge() => new()
    {
        ContractId = CaptureProtocol.ContractId,
        Major = 2,
        ExpectedPluginId = CaptureProtocol.PluginId,
        ExpectedPackageVersion = PackageVersion,
        ManifestSha256 = ManifestSha256,
        LaunchNonce = nonce
    };

    public HandshakeReply Respond(HandshakeRequest request)
    {
        if (request is not { ContractId: CaptureProtocol.ContractId, Major: 2, Minor: 0 } ||
            request.ExpectedPluginId != CaptureProtocol.PluginId || request.ExpectedPackageVersion != PackageVersion ||
            request.ManifestSha256 != ManifestSha256 ||
            !CryptographicOperations.FixedTimeEquals(request.LaunchNonce.Span, nonce.Span))
            throw new CaptureParserProtocolException("CAPTURE_PARSER_HANDSHAKE_REFUSED");

        return new HandshakeReply
        {
            ContractId = CaptureProtocol.ContractId,
            Major = 2,
            PluginId = CaptureProtocol.PluginId,
            PackageVersion = PackageVersion,
            ManifestSha256 = ManifestSha256,
            LaunchNonce = nonce,
            Capabilities = { CaptureProtocol.Capability },
            Ready = true
        };
    }

    internal void Verify(HandshakeReply reply)
    {
        if (reply is not { ContractId: CaptureProtocol.ContractId, Major: 2, Minor: 0, Ready: true } ||
            reply.PluginId != CaptureProtocol.PluginId || reply.PackageVersion != PackageVersion ||
            reply.ManifestSha256 != ManifestSha256 ||
            !CryptographicOperations.FixedTimeEquals(reply.LaunchNonce.Span, nonce.Span) ||
            reply.Capabilities.Count != 1 || reply.Capabilities[0] != CaptureProtocol.Capability)
            throw new CaptureParserProtocolException("CAPTURE_PARSER_HANDSHAKE_REFUSED");
    }
}
