using DeviceConnect.Contracts;
using Npgsql;

internal sealed record RetryDeliveryRequest(string SchemaVersion, string DestinationId, string RequestId, string Reason)
{
    public bool IsValid() => SchemaVersion == "1.0" && WireJson.IsId(DestinationId) &&
        WireJson.IsId(RequestId) && Inputs.IsReason(Reason);
}

internal sealed partial class ReviewStore
{
    internal static async Task<Reply> DeliveryAsync(NpgsqlTransaction tx, Principal p, Guid eventId, CancellationToken ct)
    {
        var rows = await Rows(tx, """
            SELECT d.destination_id, d.state, d.attempt_count, d.last_error, o.result_id, o.revision
            FROM dc.delivery d JOIN dc.outbox o USING (tenant_id, facility_id, event_id)
            WHERE d.tenant_id = @tenant AND d.facility_id = @facility AND d.event_id = @event
            """, row => new
            {
                destinationId = row.GetGuid(0), state = row.GetString(1), attemptCount = row.GetInt32(2),
                lastError = Text(row, 3), resultId = row.GetGuid(4), revision = row.GetInt32(5)
            }, ct, Scope(p, ("event", eventId)));
        return rows.Count == 0 ? Reply.Error(404, "NOT_FOUND") : Reply.Body(200, new { eventId, deliveries = rows });
    }

    internal static async Task<Reply> RetryDeliveryAsync(NpgsqlTransaction tx, Principal p, Guid eventId,
        RetryDeliveryRequest request, CancellationToken ct)
    {
        var destination = Guid.Parse(request.DestinationId);
        var outcome = (await Rows(tx, """
            SELECT dc.request_delivery_retry(@tenant, @facility, @destination, @event, @actor, @request, @reason)
            """, row => row.GetString(0), ct, Scope(p, ("destination", destination), ("event", eventId),
            ("actor", p.Actor), ("request", Guid.Parse(request.RequestId)), ("reason", request.Reason)))).Single();
        return outcome switch
        {
            "REQUEUED" => Reply.Body(202, new { eventId, destinationId = destination, status = "PENDING" }),
            "REPLAY" => Reply.Body(200, new { eventId, destinationId = destination, status = "PENDING" }),
            "CONFLICT" => Reply.Error(409, "IDEMPOTENCY_CONFLICT"),
            _ => Reply.Error(422, "DELIVERY_RETRY_REFUSED")
        };
    }
}
