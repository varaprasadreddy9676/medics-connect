using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.Capture;

public sealed record CaptureQueueItemV2(Guid CommandId, int Version, string State, byte[] Content, byte[] DetachedCms);
public sealed record CaptureGatewayStatusV2(Guid CommandId, int Version, string State);

public sealed class CaptureGatewayClient
{
    private const string BasePath = "/api/v2/edge/capture/";
    private const int QueueResponseLimit = 2_097_152;
    private const int ActionResponseLimit = 8192;
    private readonly HttpClient authorizedClient;
    private readonly Uri origin;

    public CaptureGatewayClient(HttpClient authorizedClient, Uri httpsOrigin)
    {
        if (!httpsOrigin.IsAbsoluteUri || httpsOrigin.Scheme != Uri.UriSchemeHttps || httpsOrigin.AbsolutePath != "/" ||
            httpsOrigin.UserInfo.Length != 0 || httpsOrigin.Query.Length != 0 || httpsOrigin.Fragment.Length != 0)
        {
            throw new ArgumentException("The capture gateway requires a pinned mutually authenticated HTTPS origin.");
        }

        this.authorizedClient = authorizedClient;
        origin = httpsOrigin;
    }

    public async Task<bool> RegisterAsync(CaptureSessionV2 session, CancellationToken cancellationToken)
    {
        if (!session.IsValid())
        {
            throw new ArgumentException("The capture session registration is invalid.", nameof(session));
        }

        using var request = JsonRequest(HttpMethod.Post, BasePath + "sessions", session);
        using var response = await authorizedClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        return response.StatusCode == HttpStatusCode.NoContent;
    }

    public async Task<IReadOnlyList<CaptureQueueItemV2>> ReadQueueAsync(Guid sessionId, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(origin, $"{BasePath}sessions/{sessionId:D}/commands"));
        using var response = await authorizedClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw new HttpRequestException("The authorized capture queue is unavailable.", null, response.StatusCode);
        }

        var queue = await ReadJsonAsync<CaptureQueueItemV2[]>(response, QueueResponseLimit, cancellationToken);
        if (queue is null || queue.Length > 32 || queue.Any(row => row is null || row.CommandId == Guid.Empty || row.Version <= 0 ||
            row.State is not ("REQUESTED" or "ACCEPTED" or "ARMED") || row.Content is not { Length: > 0 and <= 8192 } ||
            row.DetachedCms is not { Length: >= 256 and <= 32768 }))
        {
            throw new InvalidDataException("The reference capture queue crossed its bounds.");
        }

        return queue;
    }

    public async Task<CaptureGatewayStatusV2?> ReportAsync(Guid commandId, CaptureStatusV2 report, CancellationToken cancellationToken)
    {
        if (commandId == Guid.Empty || !report.IsValid())
        {
            throw new ArgumentException("The capture status request is invalid.", nameof(report));
        }

        using var request = JsonRequest(HttpMethod.Post, $"{BasePath}commands/{commandId:D}/status", report);
        using var response = await authorizedClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            return null;
        }

        var outcome = await ReadJsonAsync<CaptureGatewayStatusV2>(response, ActionResponseLimit, cancellationToken);
        return outcome is not null && outcome.CommandId == commandId && outcome.Version == report.ExpectedVersion + 1 &&
            outcome.State == report.State ? outcome : throw new InvalidDataException("The capture status reply does not match the exact request.");
    }

    public async Task<CaptureEvidenceReceiptV2?> SubmitAsync(PendingCaptureEvidence pending, CancellationToken cancellationToken)
    {
        _ = pending.Evidence.Decode(pending.CommandId);
        var path = pending.CommandId is { } commandId ? $"{BasePath}commands/{commandId:D}/evidence" : BasePath + "unsolicited/evidence";
        using var request = JsonRequest(HttpMethod.Post, path, pending.Evidence);
        using var response = await authorizedClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (response.StatusCode is not (HttpStatusCode.OK or HttpStatusCode.Created))
        {
            return null;
        }

        var receipt = await ReadJsonAsync<CaptureEvidenceReceiptV2>(response, ActionResponseLimit, cancellationToken);
        return receipt is not null && receipt.Matches(pending.Evidence, pending.CommandId)
            ? receipt : throw new InvalidDataException("The capture receipt did not match the original durable evidence.");
    }

    public async Task<ArtifactReceiptV2> UploadSinglePartArtifactAsync(ArtifactInitV2 artifact, ReadOnlyMemory<byte> content,
        CancellationToken cancellationToken)
    {
        if (!artifact.IsValid() || content.Length != artifact.ByteLength || content.Length > ArtifactV2.PartBytes ||
            WireJson.Sha256(content.Span) != artifact.ArtifactSha256)
            throw new ArgumentException("The exact bounded artifact does not match its reference upload metadata.", nameof(content));

        const string artifactPath = "/api/v2/edge/artifacts/";
        using var begin = JsonRequest(HttpMethod.Post, artifactPath + "uploads", artifact);
        using var started = await authorizedClient.SendAsync(begin, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (started.StatusCode is not (HttpStatusCode.OK or HttpStatusCode.Created))
            throw new HttpRequestException("Artifact upload initialization failed.", null, started.StatusCode);

        var upload = await ReadJsonAsync<ArtifactUploadV2>(started, ActionResponseLimit, cancellationToken);
        if (upload is not { SchemaVersion: "2.0", PartCount: 1, PartSizeBytes: ArtifactV2.PartBytes } ||
            upload.RawId != artifact.RawId || !WireJson.IsId(upload.UploadId) ||
            upload.State is not ("OPEN" or "FINALIZING" or "COMMITTED"))
            throw new InvalidDataException("The upload reference did not match the exact artifact.");

        var part = new ArtifactPartV2(1, content.Length, artifact.ArtifactSha256);
        var manifest = new ArtifactCompleteV2("2.0", ArtifactV2.ManifestDigest([part]), [part]);
        if (upload.State == "OPEN")
        {
            using var put = new HttpRequestMessage(HttpMethod.Put, new Uri(origin, $"{artifactPath}uploads/{upload.UploadId}/parts/1"))
            {
                Content = new ReadOnlyMemoryContent(content)
            };
            put.Content.Headers.ContentType = new("application/octet-stream");
            put.Headers.Add(ArtifactV2.PartDigestHeader, artifact.ArtifactSha256);
            using var staged = await authorizedClient.SendAsync(put, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (staged.StatusCode != HttpStatusCode.NoContent)
                throw new HttpRequestException("Artifact part staging failed.", null, staged.StatusCode);
        }

        using var finish = upload.State == "COMMITTED"
            ? new HttpRequestMessage(HttpMethod.Get, new Uri(origin, $"{artifactPath}raw-records/{artifact.RawId}/receipt"))
            : JsonRequest(HttpMethod.Post, $"{artifactPath}uploads/{upload.UploadId}/complete", manifest);
        using var completed = await authorizedClient.SendAsync(finish, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (completed.StatusCode is not (HttpStatusCode.OK or HttpStatusCode.Created))
            throw new HttpRequestException("The durable artifact receipt is unavailable.", null, completed.StatusCode);

        var receipt = await ReadJsonAsync<ArtifactReceiptV2>(completed, ActionResponseLimit, cancellationToken);
        return receipt is not null && receipt.UploadId == upload.UploadId && receipt.Matches(artifact, manifest.ManifestSha256)
            ? receipt : throw new InvalidDataException("The artifact receipt did not match the exact acknowledged upload.");
    }

    public Task<CaptureArtifactLinkReplyV2> LinkCompletedCaptureArtifactAsync(Guid commandId,
        CaptureEvidenceEnvelopeV2 evidence, CaptureEvidenceReceiptV2 captureReceipt, ArtifactReceiptV2 artifactReceipt,
        CancellationToken cancellationToken)
    {
        if (commandId == Guid.Empty || !captureReceipt.Matches(evidence, commandId) ||
            artifactReceipt is not { SchemaVersion: "2.0", Status: "DURABLE_RECEIVED" } ||
            artifactReceipt.AssignmentId != evidence.AssignmentId || artifactReceipt.Generation != evidence.Generation ||
            artifactReceipt.ProfileLockSha256 != evidence.ProfileLockSha256)
            throw new InvalidDataException("The capture and artifact receipts do not bind to the same assignment generation.");

        _ = evidence.Decode(commandId);
        return LinkArtifactAsync(new("2.0", evidence.RawId, commandId.ToString("D"), evidence.DeviceSessionId,
            evidence.IssuanceId, evidence.ContextId, evidence.ContextVersion, evidence.GatewayId, evidence.AssignmentId,
            evidence.Generation, evidence.DeviceId, evidence.ProfileLockSha256, artifactReceipt.RawId, artifactReceipt.UploadId,
            artifactReceipt.ReceiptId, artifactReceipt.ArtifactSha256, artifactReceipt.ManifestSha256), cancellationToken);
    }

    public async Task<CaptureArtifactLinkReplyV2> LinkArtifactAsync(CaptureArtifactLinkAssertionV2 assertion,
        CancellationToken cancellationToken)
    {
        if (!assertion.IsValid())
            throw new ArgumentException("The capture artifact assertion is invalid.", nameof(assertion));

        using var request = JsonRequest(HttpMethod.Post, "/api/v2/edge/artifacts/capture-links", assertion);
        using var response = await authorizedClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (response.StatusCode is not (HttpStatusCode.Created or HttpStatusCode.OK))
            throw new HttpRequestException("The capture artifact link was not accepted.", null, response.StatusCode);

        var reply = await ReadJsonAsync<CaptureArtifactLinkReplyV2>(response, ActionResponseLimit, cancellationToken);
        var outcome = response.StatusCode == HttpStatusCode.Created ? "LINKED" : "REPLAY";
        if (reply is not { SchemaVersion: "2.0", ReasonCode: null } || reply.Outcome != outcome ||
            reply.CaptureRawId != assertion.CaptureRawId || reply.ArtifactRawId != assertion.ArtifactRawId ||
            !WireJson.IsUtc(reply.LinkedAtUtc))
            throw new InvalidDataException("The artifact linkage reply did not match the exact capture assertion.");
        return reply;
    }

    private HttpRequestMessage JsonRequest<T>(HttpMethod method, string relative, T body) => new(method, new Uri(origin, relative))
    {
        Content = JsonContent.Create(body, options: WireJson.Options),
    };

    private static async Task<T?> ReadJsonAsync<T>(HttpResponseMessage response, int responseLimit, CancellationToken cancellationToken)
    {
        if (!string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            response.Content.Headers.ContentLength > responseLimit)
        {
            throw new InvalidDataException("The capture response has an invalid type or size.");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        var buffer = new byte[responseLimit + 1];
        var length = await stream.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken);
        if (length > responseLimit)
        {
            throw new InvalidDataException("The capture response exceeded its bound.");
        }

        return JsonSerializer.Deserialize<T>(buffer.AsSpan(0, length), WireJson.Options);
    }
}
