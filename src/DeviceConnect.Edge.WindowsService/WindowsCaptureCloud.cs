using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Ownership;

namespace DeviceConnect.Edge.WindowsService;

internal sealed class WindowsCaptureCloud(HttpClient client, Uri origin,
    WindowsOwnershipBinding binding, AuthorizedOwnership ownership, OwnershipAuthority signer)
{
    private const int MaximumResponseBytes = 256 * 1024;
    private const string Route = "/api/v2/edge/capture";
    private readonly string sessionId = ownership.PhysicalSessionId.ToString("D");
    private readonly string generation = binding.Grant.Generation.ToString(System.Globalization.CultureInfo.InvariantCulture);

    internal async Task RegisterAsync(CancellationToken cancellationToken)
    {
        var body = new CaptureSessionV2("2.0", binding.Grant.AssignmentId.ToString("D"), generation,
            sessionId, binding.GrantSha256);
        using var response = await SendAsync(HttpMethod.Post, Route + "/sessions", body, cancellationToken);
        if (response.StatusCode != HttpStatusCode.NoContent)
            throw new CaptureCloudException("CAPTURE_SESSION_REFUSED");
    }

    internal async Task<Delivery[]> QueueAsync(CancellationToken cancellationToken)
    {
        using var response = await SendAsync<object>(HttpMethod.Get, Route + "/sessions/" + sessionId + "/commands",
            body: null, cancellationToken);
        if (response.StatusCode != HttpStatusCode.OK)
            throw new CaptureCloudException("CAPTURE_QUEUE_UNAVAILABLE");
        var queue = await ReadAsync<Delivery[]>(response, cancellationToken);
        if (queue.Length > 32 || queue.Any(delivery => delivery is null))
            throw new CaptureCloudException("CAPTURE_QUEUE_INVALID");
        return queue;
    }

    internal SignedCaptureV2 Verify(Delivery delivery)
    {
        if (delivery.Content is not { Length: > 0 and <= 16_384 } ||
            delivery.DetachedCms is not { Length: >= 256 and <= 32_768 })
            throw new CaptureCloudException("CAPTURE_SIGNED_DOCUMENT_INVALID");
        var now = DateTimeOffset.UtcNow;
        var command = signer.Verify<SignedCaptureV2>(new SignedOwnershipDocument(delivery.Content, delivery.DetachedCms),
            OwnershipAuthorityRole.CaptureCommand, now);
        var scope = binding.Grant.Scope;
        if (command.SchemaVersion != "2.0" || command.CommandId == Guid.Empty ||
            command.CommandId != delivery.CommandId ||
            (delivery.State, delivery.Version) is not (("REQUESTED", 1) or ("ACCEPTED", 2) or ("ARMED", 3)) ||
            command.TenantId != scope.TenantId || command.FacilityId != scope.FacilityId ||
            command.GatewayId != scope.GatewayId || command.DeviceId != scope.DeviceId ||
            command.AssignmentId != binding.Grant.AssignmentId || command.Generation != generation ||
            command.DeviceSessionId != ownership.PhysicalSessionId || command.ContextId == Guid.Empty ||
            command.IssuanceId == Guid.Empty || command.ContextVersion <= 0 ||
            !WireJson.IsUtc(command.IssuedAtUtc) || !WireJson.IsUtc(command.RequestedDeadlineUtc) ||
            command.ProfileLockSha256 != binding.Grant.ProfileLockSha256 ||
            !WireJson.IsDigest(command.CorrelationSha256) || command.Capability != CaptureV2.ReferenceAcquire)
            throw new CaptureCloudException("CAPTURE_SIGNED_BINDING_REFUSED");

        var issued = DateTimeOffset.Parse(command.IssuedAtUtc, System.Globalization.CultureInfo.InvariantCulture);
        var expiry = DateTimeOffset.Parse(command.RequestedDeadlineUtc, System.Globalization.CultureInfo.InvariantCulture);
        if (issued > now || expiry <= issued || expiry - issued > TimeSpan.FromMinutes(5) ||
            expiry > binding.Grant.ExpiresAtUtc)
            throw new CaptureCloudException("CAPTURE_SIGNED_TIME_REFUSED");

        return command;
    }

    internal Task<StatusReply> TransitionAsync(SignedCaptureV2 command, int version, string state, string reason,
        CancellationToken cancellationToken, Guid? journalEventId = null) =>
        TransitionAsync(command.CommandId, command.DeviceSessionId, version, state, reason, cancellationToken, journalEventId);

    internal async Task<StatusReply> TransitionAsync(Guid commandId, Guid commandSessionId, int version, string state,
        string reason, CancellationToken cancellationToken, Guid? journalEventId = null)
    {
        var eventId = journalEventId ?? StableEventId(commandId, version, state);
        var body = new CaptureStatusV2("2.0", commandSessionId.ToString("D"), eventId.ToString("D"), version, state, reason);
        var path = Route + "/commands/" + commandId.ToString("D") + "/status";
        using var response = await SendAsync(HttpMethod.Post, path, body, cancellationToken);
        if (response.StatusCode != HttpStatusCode.OK)
            throw new CaptureCloudException("CAPTURE_TRANSITION_REFUSED", response.StatusCode);
        var result = await ReadAsync<StatusReply>(response, cancellationToken);
        if (result.CommandId != commandId || result.Version != version + 1 || result.State != state)
            throw new CaptureCloudException("CAPTURE_TRANSITION_UNVERIFIED");
        return result;
    }

    internal async Task<CaptureEvidenceReceiptV2> UploadAsync(Guid? commandId, CaptureEvidenceEnvelopeV2 envelope,
        CancellationToken cancellationToken)
    {
        var path = commandId is { } id ? Route + $"/commands/{id:D}/evidence" : Route + "/unsolicited/evidence";
        using var response = await SendAsync(HttpMethod.Post, path, envelope, cancellationToken);
        if (response.StatusCode is not (HttpStatusCode.Created or HttpStatusCode.OK))
            throw new CaptureCloudException("CAPTURE_EVIDENCE_REFUSED", response.StatusCode);
        return await ReadAsync<CaptureEvidenceReceiptV2>(response, cancellationToken);
    }

    private async Task<HttpResponseMessage> SendAsync<T>(HttpMethod method, string path, T? body,
        CancellationToken cancellationToken) where T : class
    {
        using var request = new HttpRequestMessage(method, new Uri(origin, path));
        if (body is not null)
            request.Content = JsonContent.Create(body, options: WireJson.Options);
        return await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
    }

    private static async Task<T> ReadAsync<T>(HttpResponseMessage response, CancellationToken cancellationToken) where T : class
    {
        if (response.Content.Headers.ContentType?.MediaType != "application/json")
            throw new CaptureCloudException("CAPTURE_RESPONSE_INVALID");
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        var bytes = new byte[MaximumResponseBytes + 1];
        var size = await stream.ReadAtLeastAsync(bytes, bytes.Length, false, cancellationToken);
        if (size > MaximumResponseBytes)
            throw new CaptureCloudException("CAPTURE_RESPONSE_TOO_LARGE");
        return JsonSerializer.Deserialize<T>(bytes.AsSpan(0, size), WireJson.Options)
            ?? throw new CaptureCloudException("CAPTURE_RESPONSE_INVALID");
    }

    private static Guid StableEventId(Guid commandId, int version, string state)
    {
        var text = FormattableString.Invariant($"dc.capture.status.v2|{commandId:D}|{version}|{state}");
        Span<byte> digest = stackalloc byte[32];
        System.Security.Cryptography.SHA256.HashData(Encoding.ASCII.GetBytes(text), digest);
        digest[6] = (byte)((digest[6] & 0x0f) | 0x80);
        digest[8] = (byte)((digest[8] & 0x3f) | 0x80);
        return new Guid(digest[..16], bigEndian: true);
    }

    internal sealed record Delivery(Guid CommandId, int Version, string State, byte[] Content, byte[] DetachedCms);
    internal sealed record StatusReply(Guid CommandId, int Version, string State);
}

internal sealed class CaptureCloudException(string code, HttpStatusCode? status = null) : IOException(code)
{
    public string Code { get; } = code;
    public HttpStatusCode? Status { get; } = status;
}
