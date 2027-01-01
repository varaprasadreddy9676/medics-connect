using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static async Task<Reply> ResultAsync(NpgsqlTransaction tx, Principal p, Guid result, int revision,
        CancellationToken ct)
    {
        var representation = (await Rows(tx, """
            SELECT r.representation
            FROM dc.result_revision r
            JOIN dc.outbox o USING (tenant_id, facility_id, result_id, revision)
            JOIN dc.delivery d ON (d.tenant_id, d.facility_id, d.event_id) = (o.tenant_id, o.facility_id, o.event_id)
            WHERE r.tenant_id = @tenant AND r.facility_id = @facility AND r.result_id = @result
                AND r.revision = @revision AND d.destination_id = @destination
            """, row => row.GetString(0), ct,
            Scope(p, ("result", result), ("revision", revision), ("destination", p.Destination!.Value)))).SingleOrDefault();
        if (representation is null)
            return Reply.Error(404, "NOT_FOUND");
        await AuditAsync(tx, p, result, "ELIGIBLE_RESULT_ACCESSED", ct);
        return Reply.Body(200, JsonSerializer.Deserialize<JsonElement>(representation));
    }

    internal static async Task<Reply> RecordReceiptAsync(NpgsqlTransaction tx, Principal p, ConsumerReceiptRequest receipt,
        CancellationToken ct)
    {
        var eventId = Guid.Parse(receipt.EventId);
        var receiptId = Guid.Parse(receipt.ReceiptId);
        var resultId = Guid.Parse(receipt.ResultId);
        var digest = WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(receipt, WireJson.Options));
        var deliveryKey = Scope(p, ("event", eventId), ("destination", p.Destination!.Value));
        var deliveries = await Rows(tx, """
            SELECT d.state, o.result_id, o.revision
            FROM dc.delivery d JOIN dc.outbox o USING (tenant_id, facility_id, event_id)
            WHERE d.tenant_id = @tenant AND d.facility_id = @facility AND d.event_id = @event AND d.destination_id = @destination
            FOR UPDATE OF d
            """, r => new { State = r.GetString(0), ResultId = r.GetGuid(1), Revision = r.GetInt32(2) }, ct, deliveryKey);
        if (deliveries is not [var delivery] || delivery.ResultId != resultId || delivery.Revision != receipt.Revision)
            return Reply.Error(404, "NOT_FOUND");

        var replay = (await Rows(tx, """
            SELECT body_digest, received_at FROM dc.consumer_receipt
            WHERE tenant_id = @tenant AND facility_id = @facility AND event_id = @event
                AND destination_id = @destination AND receipt_id = @receipt
            """, r => (Digest: r.GetString(0), ReceivedAt: WireJson.Utc(r.GetDateTime(1))), ct,
            [.. deliveryKey, ("receipt", receiptId)])).SingleOrDefault();
        if (replay.Digest is not null && digest == replay.Digest)
            return ReceiptReply(200, receipt, replay.ReceivedAt);
        if (replay.Digest is not null || delivery.State is "APPLICATION_CONFIRMED" or "APPLICATION_REJECTED")
        {
            await AuditAsync(tx, p, eventId, "CONSUMER_RECEIPT_CONFLICT", ct);
            return Reply.Error(409, "CONSUMER_RECEIPT_CONFLICT");
        }

        var receivedAt = await ServerTimeAsync(tx, ct);
        await Execute(tx, """
            INSERT INTO dc.consumer_receipt (tenant_id, facility_id, destination_id, event_id, receipt_id, outcome,
                external_commit_ref, reported_at, received_at, body_digest)
            VALUES (@tenant, @facility, @destination, @event, @receipt, @outcome,
                NULLIF(@reference, ''), CAST(@reported AS timestamptz), CAST(@received AS timestamptz), @digest);
            UPDATE dc.delivery SET state = @outcome, lease_token = NULL, lease_expires_at = NULL,
                ambiguous_attempt = (@outcome = 'UNCERTAIN')
            WHERE tenant_id = @tenant AND facility_id = @facility AND event_id = @event AND destination_id = @destination
            """, ct, [.. deliveryKey, ("receipt", receiptId), ("outcome", receipt.Outcome),
            ("reference", receipt.ExternalCommitRef ?? ""), ("reported", receipt.CommittedAtUtc),
            ("received", receivedAt), ("digest", digest)]);
        await AuditAsync(tx, p, eventId, "CONSUMER_RECEIPT_RECORDED", ct);
        return ReceiptReply(201, receipt, receivedAt);
    }

    private static Reply ReceiptReply(int status, ConsumerReceiptRequest receipt, string receivedAt) =>
        Reply.Body(status, new { receipt.ReceiptId, receipt.EventId, receipt.ResultId, receipt.Revision, receipt.Outcome,
            receivedAtUtc = receivedAt });
}
