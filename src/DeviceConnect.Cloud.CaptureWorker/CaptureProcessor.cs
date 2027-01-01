using System.Globalization;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Plugin.CaptureSdk;
using DeviceConnect.Plugin.Contracts.Capture.V2;
using Google.Protobuf;
using Grpc.Core;

namespace DeviceConnect.Cloud.CaptureWorker;

public sealed class CaptureProcessor(IEnumerable<CaptureDeployment> deployments) : IDisposable
{
    private readonly Dictionary<string, CaptureDeployment> packages =
        deployments.ToDictionary(x => x.ArchiveSha256, StringComparer.Ordinal);

    public async Task<CaptureParseDecision> ParseAsync(CaptureParsingLease lease, CancellationToken ct)
    {
        CaptureEvidenceEnvelopeV2 envelope;
        ReferenceCaptureFrameV2 frame;
        try
        {
            envelope = JsonSerializer.Deserialize<CaptureEvidenceEnvelopeV2>(lease.EnvelopeJson, WireJson.Options)
                ?? throw new WireException("INVALID_CAPTURE_EVIDENCE");
            var immutable = envelope.Decode(lease.CommandId);
            if (!immutable.Payload.AsSpan().SequenceEqual(lease.Payload) ||
                envelope.RawId != lease.RawId.ToString("D") || envelope.AssignmentId != lease.AssignmentId.ToString("D") ||
                envelope.Generation != lease.Generation.ToString(CultureInfo.InvariantCulture) ||
                envelope.Sequence != lease.Sequence.ToString(CultureInfo.InvariantCulture) ||
                envelope.GatewayId != lease.GatewayId.ToString("D") || envelope.DeviceId != lease.DeviceId.ToString("D") ||
                envelope.ProfileLockSha256 != lease.ProfileLockSha256 || immutable.Frame.DeviceSessionId != lease.SessionId ||
                immutable.Frame.ContextId != lease.ContextId || immutable.Frame.ContextVersion != lease.ContextVersion ||
                immutable.Frame.SourceMessageId != lease.MessageId)
                return CaptureParseDecision.Hold("CAPTURE_ORIGINAL_BINDING_MISMATCH");
            frame = immutable.Frame;
        }
        catch (Exception error) when (error is WireException or JsonException)
        {
            return CaptureParseDecision.Hold("CAPTURE_RAW_INTEGRITY_REFUSED");
        }

        if (lease.Package is not { } approved ||
            !packages.TryGetValue(approved.ArchiveSha256, out var target) || !target.Matches(approved))
            return CaptureParseDecision.Hold(lease.AuthorityHold ?? "CAPTURE_EXACT_PACKAGE_UNAVAILABLE");

        var request = new ParseRequest
        {
            AttemptId = lease.AttemptId.ToString("D"),
            RawId = lease.RawId.ToString("D"),
            PayloadSha256 = envelope.PayloadSha256,
            ProfileLockSha256 = lease.ProfileLockSha256,
            MappingVersion = approved.MappingVersion,
            Payload = ByteString.CopyFrom(lease.Payload)
        };

        try
        {
            var response = await target.Client.ParseAsync(request, frame, ct);
            if (response.Outcome != ParseOutcome.Parsed)
            {
                return response.Outcome switch
                {
                    ParseOutcome.Transient or ParseOutcome.ResourceExhausted => Transient("CAPTURE_PARSER_TRANSIENT"),
                    ParseOutcome.Unsupported => CaptureParseDecision.Hold("CAPTURE_MAPPING_UNSUPPORTED"),
                    ParseOutcome.InvalidInput => CaptureParseDecision.Hold("CAPTURE_SOURCE_FRAME_REFUSED"),
                    _ => CaptureParseDecision.Hold("CAPTURE_PARSER_SECURITY_REFUSED")
                };
            }

            var candidate = response.Candidate!;
            var candidateDigest = WireJson.Sha256(candidate.ToByteArray());
            var evidence = new VerifiedCaptureCandidate(candidate, lease.OriginalContextIssuer, envelope.PayloadSha256,
                envelope.ReceivedAtUtc, candidateDigest);
            if (lease.AuthorityHold is { } originalHold)
                return CaptureParseDecision.Hold(originalHold, evidence);
            return candidate.SourceStatus switch
            {
                "FINAL" => CaptureParseDecision.Draft(evidence),
                "PRELIMINARY" => CaptureParseDecision.Hold("SOURCE_STATUS_PRELIMINARY", evidence),
                "CORRECTED" => CaptureParseDecision.Hold("SOURCE_REVISION_REVIEW_REQUIRED", evidence),
                "QC" => CaptureParseDecision.Hold("SOURCE_NONPATIENT_QC", evidence),
                _ => CaptureParseDecision.Hold("CAPTURE_SOURCE_STATUS_UNSUPPORTED")
            };
        }
        catch (CaptureParserProtocolException error)
        {
            return error.Code == "CAPTURE_PARSER_BUSY" ? Transient(error.Code) :
                CaptureParseDecision.Hold(lease.AuthorityHold ?? error.Code);
        }
        catch (RpcException) when (ct.IsCancellationRequested)
        {
            throw new OperationCanceledException(ct);
        }
        catch (RpcException error)
        {
            return error.StatusCode switch
            {
                StatusCode.DeadlineExceeded or StatusCode.Unavailable or StatusCode.ResourceExhausted or
                    StatusCode.Cancelled => Transient("CAPTURE_PARSER_TEMPORARILY_UNAVAILABLE"),
                StatusCode.PermissionDenied or StatusCode.Unauthenticated =>
                    CaptureParseDecision.Hold(lease.AuthorityHold ?? "CAPTURE_PARSER_HANDSHAKE_REFUSED"),
                _ => CaptureParseDecision.Hold(lease.AuthorityHold ?? "CAPTURE_PARSER_RESPONSE_INVALID")
            };
        }

        CaptureParseDecision Transient(string code) => lease.AuthorityHold is { } reason
            ? CaptureParseDecision.Hold(reason)
            : CaptureParseDecision.Retry(code);
    }

    public void Dispose()
    {
        foreach (var target in packages.Values)
            target.Client.Dispose();
    }
}

public sealed class CaptureDeployment
{
    public string ArchiveSha256 { get; }
    private readonly CaptureParserIdentity identity;
    internal CaptureParserClient Client { get; }

    public CaptureDeployment(string archiveSha256, string socketPath, CaptureParserIdentity identity)
    {
        if (!WireJson.IsDigest(archiveSha256))
            throw new ArgumentException("The capture parser archive SHA-256 is required.", nameof(archiveSha256));

        ArchiveSha256 = archiveSha256;
        this.identity = identity;
        Client = new CaptureParserClient(socketPath, identity);
    }

    internal bool Matches(CapturePackageBinding approved) =>
        identity.PackageVersion == approved.Version && identity.ManifestSha256 == approved.ManifestSha256 &&
        approved.MappingVersion == CaptureProtocol.MappingVersion;
}
