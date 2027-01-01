using System.Globalization;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static async Task<Reply> RelayEventsAsync(NpgsqlTransaction tx, Principal principal, Guid routeId,
        long after, int limit, CancellationToken ct)
    {
        // One database statement gives the operator the route, grant and evidence as of the same snapshot.
        var rows = await Rows(tx, """
            SELECT r.destination_id, r.enabled, g.relay_id, g.grant_epoch,
                e.cursor, e.event_id, e.result_id, e.revision, e.created_at,
                h.handoff_id, h.relay_id, h.grant_epoch, h.recorded_at,
                a.outcome, a.application_receipt_id, a.cloud_acceptance_id, a.observed_at, a.recorded_at,
                CASE
                    WHEN NOT r.enabled THEN 'ROUTE_DISABLED'
                    WHEN g.relay_id IS NULL THEN 'GRANT_MISSING_OR_REVOKED'
                    WHEN NOT g.active THEN 'RELAY_INACTIVE'
                    WHEN g.starts_at > statement_timestamp() THEN 'GRANT_NOT_YET_VALID'
                    WHEN g.expires_at <= statement_timestamp() THEN 'GRANT_EXPIRED'
                    ELSE 'GRANT_CURRENT'
                END AS authorization_state, g.starts_at, g.expires_at,
                g.active AND g.starts_at <= statement_timestamp() AND g.expires_at > statement_timestamp() AS grant_current
            FROM dc.relay_route r
            LEFT JOIN LATERAL (
                SELECT g.relay_id, g.grant_epoch, i.active, g.starts_at, g.expires_at
                FROM dc.relay_route_grant g
                JOIN dc.relay_identity i USING (tenant_id, facility_id, relay_id)
                WHERE (g.tenant_id,g.facility_id,g.route_id)=(r.tenant_id,r.facility_id,r.route_id)
                    AND g.revoked_at IS NULL
            ) g ON true
            LEFT JOIN LATERAL (
                SELECT e.cursor,e.event_id,e.result_id,e.revision,e.created_at
                FROM dc.capture_result_event e
                WHERE (e.tenant_id,e.facility_id,e.destination_id)=(r.tenant_id,r.facility_id,r.destination_id)
                    AND e.cursor > @after
                ORDER BY e.cursor
                LIMIT @fetch
            ) e ON true
            LEFT JOIN dc.relay_handoff h ON
                (h.tenant_id,h.facility_id,h.route_id,h.destination_id,h.event_id) =
                (r.tenant_id,r.facility_id,r.route_id,r.destination_id,e.event_id)
            LEFT JOIN dc.relay_application_receipt a ON
                (a.tenant_id,a.facility_id,a.route_id,a.destination_id,a.event_id,a.relay_id,a.grant_epoch,a.handoff_id) =
                (h.tenant_id,h.facility_id,h.route_id,h.destination_id,h.event_id,h.relay_id,h.grant_epoch,h.handoff_id)
                AND (a.result_id,a.revision)=(e.result_id,e.revision)
            WHERE r.tenant_id=@tenant AND r.facility_id=@facility AND r.route_id=@route
            ORDER BY e.cursor
            """, row =>
            {
                var authorization = new RelayRouteAuthorization(row.GetString(18),
                    row.IsDBNull(19) ? null : WireJson.Utc(row.GetDateTime(19)),
                    row.IsDBNull(20) ? null : WireJson.Utc(row.GetDateTime(20)));
                var active = row.IsDBNull(21) || !row.GetBoolean(21)
                    ? null : new RelayGrantEvidence(row.GetGuid(2), Decimal(row.GetInt64(3)));
                if (row.IsDBNull(4))
                    return new RelayStatusRow(row.GetGuid(0), row.GetBoolean(1), active, authorization, null);
                var handoff = row.IsDBNull(9) ? null : new RelayHandoffEvidence(row.GetGuid(9), row.GetGuid(10),
                    Decimal(row.GetInt64(11)), WireJson.Utc(row.GetDateTime(12)));
                var application = row.IsDBNull(13) ? null : new RelayApplicationEvidence(row.GetString(13), row.GetGuid(14),
                    row.GetGuid(15), WireJson.Utc(row.GetDateTime(16)), WireJson.Utc(row.GetDateTime(17)));
                var grantState = handoff is null ? "NO_HANDOFF" :
                    active is { } current && current.RelayId == handoff.RelayId && current.GrantEpoch == handoff.GrantEpoch
                        ? "CURRENT_GRANT" : "RECONCILIATION_REQUIRED";
                return new RelayStatusRow(row.GetGuid(0), row.GetBoolean(1), active, authorization, new(
                    Decimal(row.GetInt64(4)), row.GetGuid(5), row.GetGuid(6), row.GetInt32(7), WireJson.Utc(row.GetDateTime(8)),
                    handoff is null ? "NO_DURABLE_HANDOFF" : "DURABLE_RELAY_ACCEPTED", grantState, handoff,
                    application?.Outcome ?? "NO_APPLICATION_OUTCOME_RECORDED", application));
            }, ct, Scope(principal, ("route", routeId), ("after", after), ("fetch", limit + 1)));

        if (rows.Count == 0)
            return Reply.Error(404, "NOT_FOUND");
        var first = rows[0];
        var events = rows.Take(limit).Select(row => row.Event).OfType<RelayEventEvidence>().ToArray();
        return Reply.Body(200, new
        {
            schemaVersion = "2.0", routeId, first.DestinationId, first.Enabled, currentGrant = first.Grant,
            authorization = first.Authorization,
            events, nextCursor = rows.Count > limit ? events[^1].Cursor : null,
        });
    }

    private static string Decimal(long value) => value.ToString(CultureInfo.InvariantCulture);

    private sealed record RelayGrantEvidence(Guid RelayId, string GrantEpoch);
    private sealed record RelayHandoffEvidence(Guid HandoffId, Guid RelayId, string GrantEpoch, string RecordedAtUtc);
    private sealed record RelayApplicationEvidence(string Outcome, Guid ApplicationReceiptId, Guid CloudAcceptanceId,
        string ObservedAtUtc, string RecordedAtUtc);
    private sealed record RelayEventEvidence(string Cursor, Guid EventId, Guid ResultId, int Revision, string PublishedAtUtc,
        string HandoffState, string GrantState, RelayHandoffEvidence? Handoff,
        string ApplicationState, RelayApplicationEvidence? Application);
    private sealed record RelayRouteAuthorization(string State, string? StartsAtUtc, string? ExpiresAtUtc);
    private sealed record RelayStatusRow(Guid DestinationId, bool Enabled, RelayGrantEvidence? Grant,
        RelayRouteAuthorization Authorization, RelayEventEvidence? Event);
}
