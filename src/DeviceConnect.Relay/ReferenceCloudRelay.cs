using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Core;

namespace DeviceConnect.Relay;

internal sealed class ReferenceCloudRelay(HttpClient cloud, ReferenceRelayOptions options)
{
    private const int FeedLimit = 16;
    private const int MaxFeedBytes = 65_536;

    internal async Task CheckBindingAsync(CancellationToken ct)
    {
        using var request = BoundRequest(HttpMethod.Get, UriFor("binding"));
        using var budget = Deadline(ct);
        using var response = await cloud.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, budget.Token);
        Require(response, HttpStatusCode.OK);
        var bytes = await RelayHttps.ReadJsonAsync(response, 4096, budget.Token);
        var binding = options.Binding;
        var expected = new RelayRouteBindingStatusV2("2.0", binding.TenantId, binding.FacilityId,
            binding.RelayId, binding.RouteId, binding.DestinationId, Grant.EpochText);
        if (RelayHttps.Read<RelayRouteBindingStatusV2>(bytes) != expected)
            throw new InvalidDataException("The cloud relay binding did not match the configured scope.");
    }

    internal async Task<RelayRecoveryCoverageV2> ReadRecoveryCoverageAsync(string cursor, CancellationToken ct)
    {
        if (!TryCursor(cursor, out var after))
            throw new InvalidDataException("The saved relay cursor is invalid.");
        using var request = BoundRequest(HttpMethod.Get, UriFor($"recovery-coverage?after={cursor}"));
        using var budget = Deadline(ct);
        using var response = await cloud.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, budget.Token);
        Require(response, HttpStatusCode.OK);
        var coverage = RelayHttps.Read<RelayRecoveryCoverageV2>(
            await RelayHttps.ReadJsonAsync(response, 4096, budget.Token));
        if (coverage is not { SchemaVersion: "2.0" } ||
            coverage.RouteId != options.Binding.RouteId || coverage.DestinationId != options.Binding.DestinationId ||
            coverage.AfterCursor != cursor || !TryCursor(coverage.FeedHeadCursor, out var head) ||
            !TryCursor(coverage.HandoffHeadBeyondCursor, out var handoff) ||
            !TryCursor(coverage.ApplicationHeadBeyondCursor, out var application) ||
            (handoff != 0 && (handoff <= after || handoff > head)) ||
            (application != 0 && (application <= after || application > handoff)))
            throw new InvalidDataException("The cloud recovery coverage did not match the saved relay scope.");
        return coverage;
    }

    private static bool TryCursor(string cursor, out long value)
    {
        value = 0;
        return cursor == "0" || (WireJson.IsLaneInteger(cursor) &&
            long.TryParse(cursor, NumberStyles.None, CultureInfo.InvariantCulture, out value));
    }

    internal async Task<CloudRelayPage> ReadPageAsync(string cursor, CancellationToken ct)
    {
        if (cursor != "0" && !WireJson.IsLaneInteger(cursor))
            throw new InvalidDataException("The relay cursor is invalid.");
        var path = FormattableString.Invariant($"feed?after={cursor}&limit={FeedLimit}");
        using var request = BoundRequest(HttpMethod.Get, UriFor(path));
        using var budget = Deadline(ct);
        using var response = await cloud.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, budget.Token);
        Require(response, HttpStatusCode.OK);
        var bytes = await RelayHttps.ReadJsonAsync(response, MaxFeedBytes, budget.Token);
        var page = RelayHttps.Read<CanonicalCaptureFeedV2>(bytes);
        if (page is not { SchemaVersion: "2.0", Items.Length: <= FeedLimit } ||
            page.Items.Any(e => e is null || e.SchemaVersion != "2.0" || e.EventId == Guid.Empty ||
                e.DestinationId != options.Binding.DestinationId || !WireJson.IsDigest(e.RepresentationSha256)))
            throw new InvalidDataException("The relay returned an invalid scoped feed.");
        return new CloudRelayPage(page, bytes);
    }

    internal async Task<byte[]> ReadRepresentationAsync(Guid eventId, CancellationToken ct)
    {
        using var request = BoundRequest(HttpMethod.Get, EventUri(eventId, "representation"));
        using var budget = Deadline(ct);
        using var response = await cloud.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, budget.Token);
        Require(response, HttpStatusCode.OK);
        return await RelayHttps.ReadJsonAsync(response, 65_536, budget.Token);
    }

    internal async Task<RelayCloudHandoffAcceptanceV2> PostHandoffAsync(RelayDurableHandoffV2 work, CancellationToken ct)
    {
        if (work.Binding != options.Binding)
            throw new InvalidDataException("The relay handoff is outside this route.");

        using var request = BoundRequest(HttpMethod.Post, EventUri(work.EventId, "handoff"));
        request.Content = JsonContent.Create(work.ToRequest(), options: WireJson.Options);
        using var budget = Deadline(ct);
        using var response = await cloud.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, budget.Token);
        Require(response, HttpStatusCode.OK, HttpStatusCode.Created);
        var proof = RelayHttps.Read<RelayCloudHandoffAcceptanceV2>(
            await RelayHttps.ReadJsonAsync(response, 4096, budget.Token));
        if (proof is not { SchemaVersion: "2.0", State: "RELAY_ACCEPTED" } || proof.HandoffId != work.HandoffId ||
            proof.EventId != work.EventId || !WireJson.IsUtc(proof.RecordedAtUtc))
            throw new InvalidDataException("The cloud handoff receipt did not match the durable request.");
        return proof;
    }

    internal async Task<RelayTargetReceiptAcceptanceV2> PostApplicationEvidenceAsync(RelayApplicationNotice notice,
        CancellationToken ct)
    {
        var evidence = notice.Evidence;
        if (evidence.Binding != options.Binding ||
            WireJson.Sha256(notice.ExactAuthenticatedEvidence) != notice.AuthenticatedEvidenceSha256)
            throw new InvalidDataException("The application observation is outside the relay route.");

        using var request = BoundRequest(HttpMethod.Post, EventUri(evidence.EventId, "application-receipt"));
        request.Content = new ByteArrayContent(notice.ExactAuthenticatedEvidence);
        request.Content.Headers.ContentType = new("application/json");
        using var budget = Deadline(ct);
        using var response = await cloud.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, budget.Token);
        Require(response, HttpStatusCode.OK, HttpStatusCode.Created);
        var proof = RelayHttps.Read<RelayTargetReceiptAcceptanceV2>(
            await RelayHttps.ReadJsonAsync(response, 4096, budget.Token));
        if (proof is not { SchemaVersion: "2.0", State: "APPLICATION_RECEIPT_RECORDED" } ||
            proof.EventId != evidence.EventId || proof.ApplicationReceiptId != evidence.ApplicationReceiptId ||
            proof.CloudAcceptanceId == Guid.Empty || proof.AuthenticatedEvidenceSha256 != notice.AuthenticatedEvidenceSha256 ||
            !WireJson.IsUtc(proof.CloudAcceptedAtUtc))
            throw new InvalidDataException("The cloud application receipt did not match the original signed evidence.");
        return proof;
    }

    private Uri EventUri(Guid eventId, string operation)
    {
        if (eventId == Guid.Empty)
            throw new InvalidDataException("The relay requires an exact event ID.");
        return UriFor($"events/{eventId:D}/{operation}");
    }

    private Uri UriFor(string suffix) => new(options.CloudOrigin, $"/api/v2/relay/routes/{options.Binding.RouteId:D}/{suffix}");

    internal static CancellationTokenSource Deadline(CancellationToken ct)
    {
        var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromSeconds(6));
        return budget;
    }

    private RelayGrantExpectation Grant => new(options.Binding.RelayId, options.Binding.Version);

    private HttpRequestMessage BoundRequest(HttpMethod method, Uri uri)
    {
        var request = new HttpRequestMessage(method, uri);
        request.Headers.Add(RelayGrantExpectation.RelayIdHeader, Grant.RelayId.ToString("D"));
        request.Headers.Add(RelayGrantExpectation.GrantEpochHeader, Grant.EpochText);
        return request;
    }

    private void Require(HttpResponseMessage response, params HttpStatusCode[] expected)
    {
        if (expected.Contains(response.StatusCode))
        {
            if (RelayGrantExpectation.Parse(SingleHeader(response, RelayGrantExpectation.RelayIdHeader),
                SingleHeader(response, RelayGrantExpectation.GrantEpochHeader)) != Grant)
                throw new InvalidDataException("The cloud relay response did not match the configured grant.");
            return;
        }
        var code = (int)response.StatusCode;
        var retryAfter = response.Headers.RetryAfter?.Delta ?? TimeSpan.Zero;
        throw new RelayCloudRefusal(code == 429 || code >= 500, retryAfter);
    }

    private static string? SingleHeader(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out var values) && values.ToArray() is [var value] ? value : null;
}

internal sealed record CloudRelayPage(CanonicalCaptureFeedV2 Value, byte[] ExactJson);
internal sealed class RelayCloudRefusal(bool retryable, TimeSpan retryAfter) : IOException("The cloud refused the relay operation.")
{
    internal bool Retryable { get; } = retryable;
    internal TimeSpan RetryAfter { get; } = retryAfter;
}
