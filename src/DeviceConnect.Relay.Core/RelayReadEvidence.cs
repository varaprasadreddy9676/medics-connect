namespace DeviceConnect.Relay.Core;

public sealed partial class RelayInbox
{
    public RelayDurableHandoffV2? ReadCloudAcceptedHandoff(Guid eventId)
    {
        if (eventId == Guid.Empty)
            return null;
        using var db = Open();
        using var query = Command(db, null, """
            SELECT cursor,event_id,result_id,revision,event_digest,representation_digest,handoff_id,stored_at
            FROM relay_inbox_event WHERE event_id=$event AND cloud_handoff IS NOT NULL
            """, ("$event", eventId.ToString("D")));
        using var row = query.ExecuteReader();
        return row.Read() ? ReadHandoff(row) : null;
    }
}

public sealed record RelayReconciliationPage(IReadOnlyList<RelayReconciliationWork> Items, string NextCursor);

public sealed partial class RelayInbox
{
    public RelayReconciliationPage ReadReconciliationPage(string after, int limit)
    {
        if (!RelayWire.Cursor(after, out var cursor))
            throw new ArgumentException("The reconciliation cursor is invalid.", nameof(after));
        if (limit is < 1 or > 64)
            throw new ArgumentOutOfRangeException(nameof(limit));

        using var db = Open();
        using var query = Command(db, null, """
            SELECT event_id,attempt_id,idempotency_key,result_id,revision,expires_at_ms,state,reason,cursor
            FROM relay_inbox_event WHERE state IN ($transport,$uncertain) AND cursor>$after ORDER BY cursor LIMIT $limit
            """, ("$transport", RelayEventState.TransportAccepted), ("$uncertain", RelayEventState.Uncertain),
            ("$after", cursor), ("$limit", limit));
        using var row = query.ExecuteReader();
        var items = new List<RelayReconciliationWork>();
        while (row.Read())
        {
            items.Add(new RelayReconciliationWork(new RelaySendClaim(Guid.Parse(row.GetString(0)), Guid.Parse(row.GetString(1)),
                row.GetString(2), Guid.Parse(row.GetString(3)), row.GetInt32(4), DateTimeOffset.FromUnixTimeMilliseconds(row.GetInt64(5))),
                (RelayEventState)row.GetInt32(6), row.IsDBNull(7) ? null : row.GetString(7)));
            cursor = row.GetInt64(8);
        }
        return new RelayReconciliationPage(items, RelayWire.Cursor(cursor));
    }
}
