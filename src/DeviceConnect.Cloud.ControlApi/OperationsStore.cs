using System.Globalization;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static async Task<Reply> OperationalHealthAsync(NpgsqlTransaction tx, Principal p, CancellationToken ct)
    {
        var ingest = (await Rows(tx, """
            SELECT count(*) FILTER (WHERE j.state = 'PENDING'),
                count(*) FILTER (WHERE j.state = 'LEASED'),
                count(*) FILTER (WHERE j.state = 'HELD'),
                min(r.received_at) FILTER (WHERE j.state IN ('PENDING', 'LEASED')),
                max(r.received_at)
            FROM dc.parse_job j JOIN dc.receipt r USING (tenant_id, facility_id, raw_id)
            WHERE j.tenant_id = @tenant AND j.facility_id = @facility
            """, row => new { Pending = row.GetInt64(0), Leased = row.GetInt64(1), Held = row.GetInt64(2),
                Oldest = row.IsDBNull(3) ? (DateTime?)null : row.GetDateTime(3),
                LastReceipt = row.IsDBNull(4) ? (DateTime?)null : row.GetDateTime(4) }, ct, Scope(p))).Single();

        var delivery = await Rows(tx, """
            SELECT state, count(*)
            FROM dc.delivery WHERE tenant_id = @tenant AND facility_id = @facility
            GROUP BY state ORDER BY state
            """, row => new { state = row.GetString(0), count = row.GetInt64(1) }, ct, Scope(p));
        var holdCodes = await Rows(tx, """
            SELECT outcome_code, count(*)
            FROM dc.parse_job WHERE tenant_id = @tenant AND facility_id = @facility
                AND state = 'HELD' AND outcome_code IS NOT NULL
            GROUP BY outcome_code ORDER BY count(*) DESC, outcome_code LIMIT 20
            """, row => new { code = row.GetString(0), count = row.GetInt64(1) }, ct, Scope(p));

        var observedAt = await ServerTimeAsync(tx, ct);
        var oldestAge = ingest.Oldest is { } oldest
            ? (long?)Math.Max(0, (DateTimeOffset.ParseExact(observedAt, WireJson.UtcFormat,
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal) - oldest).TotalSeconds)
            : null;
        return Reply.Body(200, new
        {
            facilityId = p.Facility, observedAtUtc = observedAt,
            acquisition = new { ingest.Pending, ingest.Leased, ingest.Held, oldestPendingAgeSeconds = oldestAge,
                lastReceiptAtUtc = ingest.LastReceipt is { } receipt ? WireJson.Utc(receipt) : null },
            delivery, holdCodes
        });
    }
}
