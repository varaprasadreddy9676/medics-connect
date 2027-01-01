using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static async Task<Reply> DirectCaptureDeliveryAsync(NpgsqlTransaction tx, Principal principal,
        Guid routeId, Guid eventId, CancellationToken ct)
    {
        // Delivery and application evidence come from one database snapshot.
        var rows = await Rows(tx, """
            SELECT q.destination_id, q.state, q.attempt_count, q.last_error,
                e.result_id, e.revision, r.representation_sha256,
                p.receipt_id, p.cloud_acceptance_id, p.evidence_sha256, p.recorded_at, p.outcome, p.rejection_code
            FROM dc.capture_direct_delivery q
            JOIN dc.capture_result_event e USING (tenant_id,facility_id,destination_id,event_id)
            JOIN dc.capture_result_revision r USING (tenant_id,facility_id,destination_id,result_id,revision)
            LEFT JOIN dc.capture_direct_receipt p USING (tenant_id,facility_id,destination_id,event_id)
            WHERE q.tenant_id=@tenant AND q.facility_id=@facility AND q.route_id=@route AND q.event_id=@event
            """, row => new
        {
            DestinationId = row.GetGuid(0),
            State = row.GetString(1),
            AttemptCount = row.GetInt32(2),
            LastError = row.IsDBNull(3) ? null : row.GetString(3),
            ResultId = row.GetGuid(4),
            Revision = row.GetInt32(5),
            RepresentationSha256 = row.GetString(6),
            ApplicationReceipt = row.IsDBNull(7) ? null : new
            {
                ApplicationReceiptId = row.GetGuid(7),
                CloudAcceptanceId = row.GetGuid(8),
                EvidenceSha256 = row.GetString(9),
                RecordedAtUtc = WireJson.Utc(row.GetDateTime(10)),
                Outcome = row.GetString(11),
                RejectionCode = row.IsDBNull(12) ? null : row.GetString(12)
            }
        }, ct, Scope(principal, ("route", routeId), ("event", eventId)));

        if (rows.Count == 0)
            return Reply.Error(404, "NOT_FOUND");
        if (rows.Count != 1)
            return Reply.Error(409, "DIRECT_CAPTURE_DELIVERY_INCONSISTENT");
        var delivery = rows[0];
        var terminalApplication = delivery.State is "APPLICATION_CONFIRMED" or "APPLICATION_REJECTED";
        if (terminalApplication != (delivery.ApplicationReceipt is not null) ||
            (delivery.ApplicationReceipt is { } receipt && receipt.Outcome != delivery.State))
            return Reply.Error(409, "DIRECT_CAPTURE_DELIVERY_INCONSISTENT");

        return Reply.Body(200, new { schemaVersion = "2.0", routeId, eventId, delivery });
    }
}
