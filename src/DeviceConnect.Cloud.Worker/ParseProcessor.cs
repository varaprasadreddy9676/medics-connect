using System.Globalization;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Plugin.Contracts.Parser.V1;
using DeviceConnect.Plugin.Sdk;
using Google.Protobuf;
using Grpc.Core;

namespace DeviceConnect.Cloud.Worker;

public sealed class ParseProcessor : IDisposable
{
    private readonly Dictionary<string, ParserDeployment> deployments;

    public ParseProcessor(IEnumerable<ParserDeployment> deployments)
    {
        this.deployments = deployments.ToDictionary(deployment => deployment.PackageSha256, StringComparer.Ordinal);
    }

    public async Task<ParseOutcome> ParseAsync(ParseLease lease, CancellationToken cancellationToken)
    {
        RawEnvelope envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<RawEnvelope>(lease.Envelope, WireJson.Options)
                ?? throw new WireException("INVALID_ENVELOPE");
            if (!lease.Payload.AsSpan().SequenceEqual(envelope.DecodePayload()) ||
                envelope.RawId != lease.RawId.ToString("D") ||
                envelope.AssignmentId != lease.AssignmentId.ToString("D") ||
                envelope.Generation != lease.Generation.ToString(CultureInfo.InvariantCulture) ||
                envelope.ProfileLockSha256 != lease.ProfileLock)
                return ParseOutcome.Hold("RAW_EVIDENCE_MISMATCH");
        }
        catch (Exception error) when (error is WireException or JsonException)
        {
            return ParseOutcome.Hold("RAW_EVIDENCE_INVALID");
        }

        var mid = SimulatorFraming.ReadMessageId(lease.Payload);
        if (mid != envelope.SourceMessageId)
            return ParseOutcome.Hold("SOURCE_MID_MISMATCH");
        var source = mid is null ? null : new SourceEvidence(mid, envelope.PayloadSha256);

        if (lease.Parser is not { Revoked: false } approved ||
            !deployments.TryGetValue(approved.ParserPackageSha256, out var deployment) ||
            !deployment.Matches(approved))
            return ParseOutcome.Hold("BLOCKED_VERSION", source);

        var request = new ParseRequest
        {
            RawId = lease.RawId.ToString("D"),
            AttemptId = lease.AttemptId.ToString("D"),
            ProfileLockSha256 = lease.ProfileLock,
            PayloadSha256 = envelope.PayloadSha256,
            MappingVersion = approved.MappingVersion,
            Payload = ByteString.CopyFrom(lease.Payload)
        };

        try
        {
            var reply = await deployment.Client.ParseAsync(request, envelope.SourceMessageId, cancellationToken);
            return reply.Status switch
            {
                ParseStatus.Parsed when source is not null => BuildCandidate(approved, reply, source),
                ParseStatus.Transient or ParseStatus.ResourceExhausted => ParseOutcome.Retry("PARSER_TRANSIENT", source),
                ParseStatus.InvalidInput => ParseOutcome.Hold("INVALID_INPUT", source),
                ParseStatus.Unsupported => ParseOutcome.Hold("BLOCKED_VERSION", source),
                _ => ParseOutcome.Hold("PARSER_SECURITY_REJECTED", source)
            };
        }
        catch (ParserProtocolException error)
        {
            return error.Message == "PARSER_CLIENT_BUSY"
                ? ParseOutcome.Retry("PARSER_CAPACITY", source)
                : ParseOutcome.Hold("PARSER_RESPONSE_INVALID", source);
        }
        catch (RpcException) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (RpcException error)
        {
            return error.StatusCode switch
            {
                StatusCode.DeadlineExceeded => ParseOutcome.Retry("PARSER_TIMEOUT", source),
                StatusCode.Unavailable or StatusCode.ResourceExhausted or StatusCode.Cancelled =>
                    ParseOutcome.Retry("PARSER_TEMPORARILY_UNAVAILABLE", source),
                StatusCode.PermissionDenied or StatusCode.Unauthenticated => ParseOutcome.Hold("BLOCKED_VERSION", source),
                _ => ParseOutcome.Hold("PARSER_RESPONSE_INVALID", source)
            };
        }
    }

    public void Dispose()
    {
        foreach (var deployment in deployments.Values)
            deployment.Client.Dispose();
    }

    private static ParseOutcome BuildCandidate(ApprovedParser parser, ParseReply reply, SourceEvidence source)
    {
        var evidence = new MappedEvidence(parser.ContextIssuer, reply.SourceContextIdentifier, reply.SourceMessageId,
            reply.SourceStatus, new Measurement("iop.right", "right", null, "mmHg", reply.Fields[0].OriginalValue),
            new Measurement("iop.left", "left", null, "mmHg", reply.Fields[1].OriginalValue), parser.MappingVersion);
        var candidate = new Candidate(evidence.ContextIssuer, evidence.ContextIdentifier, evidence.SourceMessageId,
            evidence.SourceStatus, evidence.Right.ValueOriginal, evidence.Left.ValueOriginal,
            WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(evidence, WireJson.Options)));

        return reply.Warnings.Count == 0
            ? ParseOutcome.Draft(candidate, source)
            : ParseOutcome.Hold("UNMATCHED_CONTEXT", source, candidate);
    }

    private sealed record Measurement(string Code, string Laterality, string? UnitOriginal, string UnitProfileDeclared,
        string ValueOriginal);
    private sealed record MappedEvidence(string ContextIssuer, string ContextIdentifier, string SourceMessageId,
        string SourceStatus, Measurement Right, Measurement Left, string MappingVersion);
}

public sealed class ParserDeployment
{
    public string PackageSha256 { get; }
    internal ParserIdentity Identity { get; }
    internal ParserClient Client { get; }

    public ParserDeployment(string packageSha256, string socketPath, ParserIdentity identity)
    {
        if (!ParserWire.IsDigest(packageSha256))
            throw new ArgumentException("Invalid parser archive digest.", nameof(packageSha256));

        PackageSha256 = packageSha256;
        Identity = identity;
        Client = new ParserClient(socketPath, identity);
    }

    internal bool Matches(ApprovedParser approved) =>
        approved.PluginId == Identity.PluginId && approved.PackageVersion == Identity.PackageVersion &&
        approved.ManifestSha256 == Identity.ManifestSha256 && approved.MappingVersion == ParserWire.MappingVersion;
}
