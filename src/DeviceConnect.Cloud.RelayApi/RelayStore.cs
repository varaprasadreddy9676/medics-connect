using System.Globalization;
using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class RelayStore(NpgsqlDataSource database)
{
    private sealed record Route(Guid Tenant, Guid Facility, Guid RouteId, Guid RelayId, Guid Destination, long Epoch)
    {
        internal (string, object)[] Bind(params (string, object)[] parameters) =>
            [("tenant", Tenant), ("facility", Facility), ("destination", Destination), .. parameters];
    }

    internal Task<IResult> ReadBindingAsync(string fingerprint, RelayGrantExpectation expected, Guid routeId,
        CancellationToken ct) => ScopedAsync(fingerprint, expected, routeId, (tx, scope) =>
        Task.FromResult<IResult>(Results.Json(new RelayRouteBindingStatusV2("2.0", scope.Tenant, scope.Facility,
            scope.RelayId, scope.RouteId, scope.Destination, Decimal(scope.Epoch)), WireJson.Options)), ct);

    internal Task<IResult> ReadRecoveryCoverageAsync(string fingerprint, RelayGrantExpectation expected, Guid routeId,
        long after, CancellationToken ct) => ScopedAsync(fingerprint, expected, routeId, async (tx, scope) =>
    {
        await using var query = Command(tx, """
            SELECT
                COALESCE((
                    SELECT max(event.cursor)
                    FROM dc.capture_result_event event
                    WHERE event.tenant_id=@tenant AND event.facility_id=@facility
                        AND event.destination_id=@destination
                ),0),
                COALESCE((
                    SELECT max(event.cursor)
                    FROM dc.capture_result_event event
                    JOIN dc.relay_handoff handoff ON
                        (handoff.tenant_id,handoff.facility_id,handoff.destination_id,handoff.event_id) =
                        (event.tenant_id,event.facility_id,event.destination_id,event.event_id)
                    WHERE event.tenant_id=@tenant AND event.facility_id=@facility
                        AND event.destination_id=@destination AND handoff.route_id=@route AND event.cursor>@after
                ),0),
                COALESCE((
                    SELECT max(event.cursor)
                    FROM dc.capture_result_event event
                    JOIN dc.relay_application_receipt application ON
                        (application.tenant_id,application.facility_id,application.destination_id,application.event_id) =
                        (event.tenant_id,event.facility_id,event.destination_id,event.event_id)
                    WHERE event.tenant_id=@tenant AND event.facility_id=@facility
                        AND event.destination_id=@destination AND application.route_id=@route AND event.cursor>@after
                ),0)
            """, scope.Bind(("route", scope.RouteId), ("after", after)));
        await using var row = await query.ExecuteReaderAsync(ct);
        if (!await row.ReadAsync(ct))
            return Problem(404, "RELAY_ROUTE_UNAVAILABLE");
        return Results.Json(new RelayRecoveryCoverageV2("2.0", scope.RouteId, scope.Destination, Decimal(after),
            Decimal(row.GetInt64(0)), Decimal(row.GetInt64(1)), Decimal(row.GetInt64(2))), WireJson.Options);
    }, ct);

    internal async Task<IResult> FeedAsync(string fingerprint, RelayGrantExpectation expected, Guid routeId, long after, int limit, CancellationToken ct) =>
        await ScopedAsync(fingerprint, expected, routeId, async (tx, scope) =>
        {
            await using var query = Command(tx, """
                SELECT e.event_id,e.cursor,e.result_id,e.revision,r.representation_sha256,e.created_at
                FROM dc.capture_result_event e JOIN dc.capture_result_revision r
                    USING (tenant_id,facility_id,destination_id,result_id,revision)
                WHERE e.tenant_id=@tenant AND e.facility_id=@facility AND e.destination_id=@destination AND e.cursor>@after
                ORDER BY e.cursor LIMIT @take
                """, scope.Bind(("after", after), ("take", limit + 1)));
            var events = new List<CanonicalCaptureEventV2>(limit + 1);
            await using var row = await query.ExecuteReaderAsync(ct);
            while (await row.ReadAsync(ct))
            {
                var result = row.GetGuid(2);
                var revision = row.GetInt32(3);
                events.Add(new("2.0", row.GetGuid(0), scope.Destination, Decimal(row.GetInt64(1)),
                    CanonicalCaptureEventV2.TypeForRevision(revision), result, revision, row.GetString(4),
                    CanonicalCaptureEventV2.PathFor(result, revision), WireJson.Utc(row.GetDateTime(5))));
            }
            var page = events.Take(limit).ToArray();
            return Results.Json(new CanonicalCaptureFeedV2("2.0", page,
                page.LastOrDefault()?.Cursor ?? Decimal(after), events.Count > limit), WireJson.Options);
        }, ct);

    internal async Task<IResult> RepresentationAsync(string fingerprint, RelayGrantExpectation expected, Guid routeId, Guid eventId, CancellationToken ct) =>
        await ScopedAsync(fingerprint, expected, routeId, async (tx, scope) =>
        {
            await using var query = Command(tx, """
                SELECT r.representation FROM dc.capture_result_event e JOIN dc.capture_result_revision r
                    USING (tenant_id,facility_id,destination_id,result_id,revision)
                WHERE e.tenant_id=@tenant AND e.facility_id=@facility AND e.destination_id=@destination AND e.event_id=@event
                """, scope.Bind(("event", eventId)));
            return await query.ExecuteScalarAsync(ct) is byte[] bytes
                ? Results.Bytes(bytes, "application/json") : Problem(404, "RELAY_EVENT_UNAVAILABLE");
        }, ct);

    internal async Task<IResult> HandoffAsync(string fingerprint, RelayGrantExpectation expected, Guid routeId, Guid eventId, RelayHandoffRequestV2 request,
        CancellationToken ct) => await ScopedAsync(fingerprint, expected, routeId, async (tx, scope) =>
    {
        var requestDigest = WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(request, WireJson.Options));
        var parameters = scope.Bind(("route", scope.RouteId), ("relay", scope.RelayId), ("epoch", scope.Epoch),
            ("event", eventId), ("handoff", request.HandoffId), ("digest", requestDigest),
            ("result", request.ResultId), ("revision", request.Revision), ("cursor", ParseCursor(request.Cursor)),
            ("body_digest", request.RepresentationSha256));
        await using var insert = Command(tx, """
            INSERT INTO dc.relay_handoff (tenant_id,facility_id,route_id,destination_id,event_id,relay_id,grant_epoch,
                handoff_id,request_sha256)
            SELECT e.tenant_id,e.facility_id,@route,e.destination_id,e.event_id,@relay,@epoch,@handoff,@digest
            FROM dc.capture_result_event e JOIN dc.capture_result_revision r
                USING (tenant_id,facility_id,destination_id,result_id,revision)
            WHERE e.tenant_id=@tenant AND e.facility_id=@facility AND e.destination_id=@destination AND e.event_id=@event
                AND e.result_id=@result AND e.revision=@revision AND e.cursor=@cursor AND r.representation_sha256=@body_digest
            ON CONFLICT DO NOTHING RETURNING recorded_at
            """, parameters);
        if (await insert.ExecuteScalarAsync(ct) is DateTime created)
            return Receipt(created, 201);

        await using var prior = Command(tx, """
            SELECT event_id,handoff_id,relay_id,grant_epoch,request_sha256,recorded_at FROM dc.relay_handoff
            WHERE tenant_id=@tenant AND facility_id=@facility AND route_id=@route AND
                (event_id=@event OR handoff_id=@handoff)
            """, parameters);
        await using var row = await prior.ExecuteReaderAsync(ct);
        if (!await row.ReadAsync(ct))
            return Problem(404, "RELAY_EVENT_UNAVAILABLE");
        var same = row.GetGuid(0) == eventId && row.GetGuid(1) == request.HandoffId &&
            row.GetGuid(2) == scope.RelayId && row.GetInt64(3) == scope.Epoch && row.GetString(4) == requestDigest;
        return same ? Receipt(row.GetDateTime(5), 200) : Problem(409, "RELAY_HANDOFF_CONFLICT");

        IResult Receipt(DateTime recorded, int status) => Results.Json(new RelayCloudHandoffAcceptanceV2("2.0", "RELAY_ACCEPTED",
            request.HandoffId, eventId, WireJson.Utc(recorded)), WireJson.Options, statusCode: status);
    }, ct);

    private async Task<IResult> ScopedAsync(string fingerprint, RelayGrantExpectation expected, Guid routeId,
        Func<NpgsqlTransaction, Route, Task<IResult>> operation, CancellationToken ct)
    {
        await using var connection = await database.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        await using var query = Command(tx, "SELECT * FROM dc.resolve_relay_route(@fingerprint,@route)",
            [("fingerprint", fingerprint), ("route", routeId)]);
        Route scope;
        await using (var row = await query.ExecuteReaderAsync(ct))
        {
            if (!await row.ReadAsync(ct))
                return Problem(404, "RELAY_ROUTE_UNAVAILABLE");
            scope = new(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2), row.GetGuid(3), row.GetGuid(4), row.GetInt64(5));
            if (scope.RelayId != expected.RelayId || scope.Epoch != expected.Epoch || await row.ReadAsync(ct))
                return Problem(404, "RELAY_ROUTE_UNAVAILABLE");
        }
        await using var bind = Command(tx, """
            SELECT set_config('dc.tenant_id',@tenant,true),set_config('dc.facility_id',@facility,true)
            """, [("tenant", scope.Tenant.ToString("D")), ("facility", scope.Facility.ToString("D"))]);
        await bind.ExecuteNonQueryAsync(ct);
        var result = await operation(tx, scope);
        await tx.CommitAsync(ct);
        return result;
    }

    internal static long ParseCursor(string cursor) => long.Parse(cursor, NumberStyles.None, CultureInfo.InvariantCulture);

    private static string Decimal(long cursor) => cursor.ToString(CultureInfo.InvariantCulture);

    internal static IResult Problem(int status, string code) =>
        Results.Json(new { status, code }, WireJson.Options, "application/problem+json", status);

    private static NpgsqlCommand Command(NpgsqlTransaction transaction, string sql, (string, object)[] values)
    {
        var query = new NpgsqlCommand(sql, transaction.Connection, transaction);
        foreach (var (name, value) in values)
            query.Parameters.AddWithValue(name, value);
        return query;
    }
}
