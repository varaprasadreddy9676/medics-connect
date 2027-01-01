using DeviceConnect.Contracts;

namespace DeviceConnect.Consumer.Sample;

internal sealed partial class DirectCaptureJournal
{
    internal DirectCaptureReceiptWork? TakeReceipt()
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: false);
        var now = clock.GetUtcNow().ToUnixTimeMilliseconds();
        var lease = Guid.NewGuid().ToString("D");
        using var take = Command(connection, transaction, """
            UPDATE capture_receipt_outbox
            SET state='REPORTING', lease=$lease, lease_expires_at_ms=$expiry,
                attempt_count=min(attempt_count+1,10000)
            WHERE event_id=(
                SELECT event_id FROM capture_receipt_outbox
                WHERE (state='PENDING' AND due_at_ms <= $now)
                    OR (state='REPORTING' AND lease_expires_at_ms <= $now)
                ORDER BY due_at_ms,event_id LIMIT 1
            )
            RETURNING event_id,attempt_id,receipt_id,exact_proof,attempt_count
            """, ("$lease", lease), ("$expiry", now + 30_000), ("$now", now));
        DirectCaptureReceiptWork? work;
        using (var row = take.ExecuteReader())
        {
            work = row.Read() ? new DirectCaptureReceiptWork(Guid.Parse(row.GetString(0)), Guid.Parse(row.GetString(1)),
                Guid.Parse(row.GetString(2)), (byte[])row[3], lease, row.GetInt32(4)) : null;
        }
        transaction.Commit();
        return work;
    }

    internal void FinishReceipt(DirectCaptureReceiptWork work, ReceiptReport report)
    {
        if (report.Confirmation)
            throw new InvalidOperationException("An accepted direct application receipt requires its exact cloud proof.");

        var retry = TimeSpan.FromSeconds(Math.Min(120, 1 << Math.Min(7, work.Attempt)));
        if (report.RetryAfter is { } observed && observed > retry)
            retry = observed > TimeSpan.FromMinutes(5) ? TimeSpan.FromMinutes(5) : observed;
        var now = clock.GetUtcNow();
        using var connection = Open();
        using var finish = Command(connection, null, """
            UPDATE capture_receipt_outbox
            SET state=$state, due_at_ms=$due, lease=NULL, lease_expires_at_ms=NULL, last_issue=$issue
            WHERE event_id=$event AND attempt_id=$attempt AND receipt_id=$receipt AND exact_proof=$proof
                AND state='REPORTING' AND lease=$lease AND lease_expires_at_ms>$now
            """, ("$state", report.PermanentRefusal ? "HELD" : "PENDING"), ("$due", (now + retry).ToUnixTimeMilliseconds()),
            ("$issue", report.Issue ?? "RECEIPT_RETRY"), ("$event", work.EventId.ToString("D")),
            ("$attempt", work.AttemptId.ToString("D")), ("$receipt", work.ReceiptId.ToString("D")),
            ("$proof", work.Proof), ("$lease", work.Lease), ("$now", now.ToUnixTimeMilliseconds()));
        finish.ExecuteNonQuery();
    }

    internal bool AcknowledgeReceipt(DirectCaptureReceiptWork work, DirectCaptureReceiptAcceptanceV2 acceptance)
    {
        if (acceptance is not { SchemaVersion: "2.0", State: "APPLICATION_RECEIPT_RECORDED" } ||
            acceptance.EventId != work.EventId || acceptance.ApplicationReceiptId != work.ReceiptId ||
            acceptance.CloudAcceptanceId == Guid.Empty || !WireJson.IsUtc(acceptance.CloudAcceptedAtUtc) ||
            acceptance.AuthenticatedEvidenceSha256 != WireJson.Sha256(work.Proof))
            return false;

        using var connection = Open();
        using var finish = Command(connection, null, """
            UPDATE capture_receipt_outbox SET state='SENT', lease=NULL, lease_expires_at_ms=NULL, last_issue=NULL,
                cloud_acceptance_id=$acceptance, cloud_acceptance_at_utc=$accepted
            WHERE event_id=$event AND attempt_id=$attempt AND receipt_id=$receipt AND exact_proof=$proof
                AND state='REPORTING' AND lease=$lease AND lease_expires_at_ms>$now
            """, ("$acceptance", acceptance.CloudAcceptanceId.ToString("D")), ("$accepted", acceptance.CloudAcceptedAtUtc),
            ("$event", work.EventId.ToString("D")), ("$attempt", work.AttemptId.ToString("D")),
            ("$receipt", work.ReceiptId.ToString("D")), ("$proof", work.Proof), ("$lease", work.Lease),
            ("$now", clock.GetUtcNow().ToUnixTimeMilliseconds()));
        return finish.ExecuteNonQuery() == 1;
    }
}
