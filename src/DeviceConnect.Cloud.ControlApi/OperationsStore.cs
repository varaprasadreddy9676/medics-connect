using System.Globalization;
using System.Text.Json.Serialization;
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

        var captureAcquisition = await CaptureAcquisitionHealthAsync(tx, p, ct);

        var captureCommands = await ScopedCountsAsync(tx, p, """
            SELECT CASE WHEN state IN ('REQUESTED','ACCEPTED','ARMED','EXECUTING','UNCERTAIN') THEN state END AS state
            FROM (SELECT state FROM dc.capture_command WHERE tenant_id=@tenant AND facility_id=@facility LIMIT 10001) command
            """, [("dc.capture_command", "tenant_id facility_id state")], ct);

        var capturePolicy = await ScopedCountsAsync(tx, p, """
            SELECT CASE WHEN position=1 AND disposition IN ('HELD','REVIEW_REQUIRED') THEN disposition END AS state
            FROM (
                SELECT disposition,row_number() OVER (PARTITION BY raw_id ORDER BY ordinal DESC) position
                FROM (
                    SELECT raw_id,ordinal,disposition FROM dc.capture_technical_outcome
                    WHERE tenant_id=@tenant AND facility_id=@facility LIMIT 10001
                ) outcomes
            ) latest
            """, [("dc.capture_technical_outcome", "tenant_id facility_id raw_id ordinal disposition")], ct);

        var relayOutcomes = await ScopedCountsAsync(tx, p, """
            SELECT CASE
                WHEN handoff.handoff_id IS NULL THEN 'AWAITING_HANDOFF'
                WHEN application.outcome IN ('APPLICATION_CONFIRMED','APPLICATION_REJECTED') THEN application.outcome
                ELSE 'HANDOFF_DURABLE_AWAITING_APPLICATION'
            END AS state, CASE WHEN application.outcome IS NULL THEN scoped_events.created_at END AS pending_since
            FROM (
                SELECT r.tenant_id,r.facility_id,r.route_id,r.destination_id,e.event_id,e.created_at
                FROM dc.relay_route r JOIN dc.capture_result_event e USING (tenant_id,facility_id,destination_id)
                WHERE r.tenant_id=@tenant AND r.facility_id=@facility AND r.enabled LIMIT 10001
            ) scoped_events
            LEFT JOIN dc.relay_handoff handoff USING (tenant_id,facility_id,route_id,destination_id,event_id)
            LEFT JOIN dc.relay_application_receipt application ON
                (application.tenant_id,application.facility_id,application.route_id,application.destination_id,
                 application.event_id,application.handoff_id,application.grant_epoch,application.relay_id)=
                (handoff.tenant_id,handoff.facility_id,handoff.route_id,handoff.destination_id,
                 handoff.event_id,handoff.handoff_id,handoff.grant_epoch,handoff.relay_id)
            """, [("dc.relay_route", "tenant_id facility_id route_id destination_id enabled"),
                ("dc.capture_result_event", "tenant_id facility_id destination_id event_id created_at"),
                ("dc.relay_handoff", "tenant_id facility_id route_id destination_id event_id handoff_id grant_epoch relay_id"),
                ("dc.relay_application_receipt", "tenant_id facility_id route_id destination_id event_id handoff_id grant_epoch relay_id outcome")], ct,
            includePendingAge: true);

        var directDelivery = await ScopedCountsAsync(tx, p, """
            SELECT q.state, CASE WHEN q.state IN ('PENDING','LEASED','TRANSPORT_ACCEPTED') THEN e.created_at END AS pending_since
            FROM dc.capture_direct_delivery q
            JOIN dc.capture_result_event e USING (tenant_id,facility_id,destination_id,event_id)
            WHERE q.tenant_id=@tenant AND q.facility_id=@facility LIMIT 10001
            """, [("dc.capture_direct_delivery", "tenant_id facility_id destination_id event_id state"),
                ("dc.capture_result_event", "tenant_id facility_id destination_id event_id created_at")], ct, includePendingAge: true);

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
            delivery, holdCodes, captureAcquisition, captureCommands, capturePolicy, relayOutcomes, directDelivery
        });
    }

    private static async Task<CaptureAcquisitionHealth> CaptureAcquisitionHealthAsync(NpgsqlTransaction tx,
        Principal principal, CancellationToken ct)
    {
        if (!await CanReadOperationSourcesAsync(tx, [("dc.capture_parse_job", "tenant_id facility_id state created_at")], ct))
            return new("UNAVAILABLE", null, null, null, null);

        var snapshot = (await Rows(tx, """
            WITH bounded AS MATERIALIZED (
                SELECT state,created_at FROM dc.capture_parse_job
                WHERE tenant_id=@tenant AND facility_id=@facility AND state IN ('PENDING','LEASED','HELD')
                LIMIT 10001
            )
            SELECT count(*),count(*) FILTER (WHERE state='PENDING'),count(*) FILTER (WHERE state='LEASED'),
                count(*) FILTER (WHERE state='HELD'),
                floor(extract(epoch FROM
                    (statement_timestamp()-min(created_at) FILTER (WHERE state IN ('PENDING','LEASED')))))::bigint
            FROM bounded
            """, row => (Count: row.GetInt64(0), Pending: row.GetInt64(1), Leased: row.GetInt64(2),
                Held: row.GetInt64(3), Age: row.IsDBNull(4) ? (long?)null : Math.Max(0, row.GetInt64(4))), ct, Scope(principal))).Single();
        return snapshot.Count > 10_000
            ? new("LIMIT_EXCEEDED", null, null, null, null)
            : new("AVAILABLE", snapshot.Pending, snapshot.Leased, snapshot.Held, snapshot.Age);
    }

    private static async Task<bool> CanReadOperationSourcesAsync(NpgsqlTransaction tx,
        (string Table, string Columns)[] sources, CancellationToken ct)
    {
        var required = sources.SelectMany(source => source.Columns.Split(' ').Select(column => (source.Table, Column: column))).ToArray();
        return (await Rows(tx, """
            SELECT bool_and(COALESCE(
                row_security_active(attribute.attrelid) AND
                has_column_privilege(attribute.attrelid,attribute.attnum,'SELECT'),false))
            FROM unnest(@tables::text[],@columns::text[]) AS wanted(table_name,column_name)
            LEFT JOIN pg_attribute attribute ON attribute.attrelid=to_regclass(wanted.table_name)
                AND attribute.attname=wanted.column_name AND attribute.attnum>0 AND NOT attribute.attisdropped
            """, row => row.GetBoolean(0), ct, ("tables", required.Select(entry => entry.Table).ToArray()),
            ("columns", required.Select(entry => entry.Column).ToArray()))).Single();
    }

    private static async Task<OperationalCountGroup> ScopedCountsAsync(NpgsqlTransaction tx, Principal principal,
        string sourceSql, (string Table, string Columns)[] sources, CancellationToken ct, bool includePendingAge = false)
    {
        if (!await CanReadOperationSourcesAsync(tx, sources, ct))
            return new("UNAVAILABLE", []);

        // The SQL source is an internal fixed query, never user input. An incomplete group is never reported as a count.
        var pendingAge = includePendingAge
            ? "floor(extract(epoch FROM statement_timestamp()-min(pending_since)))::bigint"
            : "NULL::bigint";
        var rows = await Rows(tx, $"""
            WITH bounded AS MATERIALIZED ({sourceSql}),
                 states AS (SELECT state,count(*) amount FROM bounded WHERE state IS NOT NULL GROUP BY state)
            SELECT totals.sample_size, states.state, states.amount, totals.oldest_age
            FROM (SELECT count(*) sample_size, {pendingAge} oldest_age FROM bounded) totals LEFT JOIN states ON true
            ORDER BY states.state
            """, row => (Size: row.GetInt64(0), Count: row.IsDBNull(1) ? null :
                new OperationalStateCount(row.GetString(1), row.GetInt64(2)),
                Age: row.IsDBNull(3) ? (long?)null : Math.Max(0, row.GetInt64(3))), ct, Scope(principal));
        return rows[0].Size > 10_000 ? new("LIMIT_EXCEEDED", []) :
            new("AVAILABLE", rows.Select(row => row.Count).OfType<OperationalStateCount>().ToArray(), rows[0].Age);
    }

    private sealed record CaptureAcquisitionHealth(string Availability, long? Pending, long? Leased,
        long? Held, long? OldestPendingAgeSeconds);
    private sealed record OperationalCountGroup(string Availability, OperationalStateCount[] Counts,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? OldestPendingAgeSeconds = null);
    private sealed record OperationalStateCount(string State, long Count);
}
