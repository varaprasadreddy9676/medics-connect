using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Core;

namespace DeviceConnect.Relay;

internal sealed class ReferenceRestTarget(HttpClient target, ReferenceRelayOptions options)
{
    internal async Task<bool> PostTransportAsync(RelaySendIntent intent, RelayDurableHandoffV2 handoff, CancellationToken ct)
    {
        if (intent.Claim.EventId != handoff.EventId || intent.Claim.ResultId != handoff.ResultId ||
            intent.Claim.Revision != handoff.Revision || handoff.Binding != options.Binding ||
            WireJson.Sha256(intent.Representation) != handoff.RepresentationSha256)
            throw new InvalidDataException("The target transport does not match the cloud handoff.");

        using var request = new HttpRequestMessage(HttpMethod.Post, options.TargetEndpoint);
        request.Headers.ConnectionClose = true;
        request.Headers.Add("X-DeviceConnect-Reference", "2.0");
        request.Headers.Add("X-DeviceConnect-Tenant", options.Binding.TenantId.ToString("D"));
        request.Headers.Add("X-DeviceConnect-Facility", options.Binding.FacilityId.ToString("D"));
        request.Headers.Add("X-DeviceConnect-Relay", options.Binding.RelayId.ToString("D"));
        request.Headers.Add("X-DeviceConnect-Route", options.Binding.RouteId.ToString("D"));
        request.Headers.Add("X-DeviceConnect-Destination", options.Binding.DestinationId.ToString("D"));
        request.Headers.Add("X-DeviceConnect-Grant-Epoch", options.Binding.Version.ToString(CultureInfo.InvariantCulture));
        request.Headers.Add("X-DeviceConnect-Handoff", handoff.HandoffId.ToString("D"));
        request.Headers.Add("X-DeviceConnect-Event", handoff.EventId.ToString("D"));
        request.Headers.Add("X-DeviceConnect-Result", handoff.ResultId.ToString("D"));
        request.Headers.Add("X-DeviceConnect-Revision", handoff.Revision.ToString(CultureInfo.InvariantCulture));
        request.Headers.Add("X-DeviceConnect-Attempt", intent.Claim.AttemptId.ToString("D"));
        request.Headers.Add("X-DeviceConnect-Representation-Sha256", handoff.RepresentationSha256);
        request.Headers.Add("Idempotency-Key", intent.Claim.IdempotencyKey);
        request.Content = new ByteArrayContent(intent.Representation);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");

        using var budget = ReferenceCloudRelay.Deadline(ct);
        using var response = await target.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, budget.Token);
        if (response.StatusCode != HttpStatusCode.Accepted)
            return false;

        var accepted = RelayHttps.Read<RelayTargetTransportReceipt>(
            await RelayHttps.ReadJsonAsync(response, 4096, budget.Token));
        return accepted is { SchemaVersion: "2.0", State: "TRANSPORT_ACCEPTED" } &&
            accepted.RouteId == options.Binding.RouteId && accepted.HandoffId == handoff.HandoffId &&
            accepted.EventId == intent.Claim.EventId && accepted.AttemptId == intent.Claim.AttemptId &&
            accepted.RepresentationSha256 == handoff.RepresentationSha256;
    }

    internal async Task<byte[]?> ReadApplicationEvidenceAsync(Guid eventId, CancellationToken ct)
    {
        if (eventId == Guid.Empty)
            throw new ArgumentException("A reconciliation lookup requires one event ID.", nameof(eventId));

        var path = new Uri(options.TargetEndpoint, $"/api/v2/reference-relay/receipts/{eventId:D}");
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.ConnectionClose = true;
        request.Headers.Add("X-DeviceConnect-Reference", "2.0");
        request.Headers.Add("X-DeviceConnect-Route", options.Binding.RouteId.ToString("D"));
        using var budget = ReferenceCloudRelay.Deadline(ct);
        using var response = await target.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, budget.Token);
        if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.NoContent)
            return null;
        if (response.StatusCode != HttpStatusCode.OK)
            throw new HttpRequestException("The approved target did not expose reconciliation evidence.");
        return await RelayHttps.ReadJsonAsync(response, 8192, budget.Token);
    }
}

internal sealed record RelayTargetTransportReceipt(string SchemaVersion, string State, Guid RouteId, Guid HandoffId,
    Guid EventId, Guid AttemptId, string RepresentationSha256);
