using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static Task<Reply> RecordDirectReconciliationAsync(NpgsqlTransaction tx, Principal principal,
        Guid route, Guid eventId, DirectReconciliationRequest request, string key, CancellationToken ct) =>
        IdempotentAsync(tx, principal, "capture.direct.reconciliation", key, new { route, eventId, request },
            () => RecordDirectReconciliationCoreAsync(tx, principal, route, eventId, request, ct), ct);

    private static async Task<Reply> RecordDirectReconciliationCoreAsync(NpgsqlTransaction tx, Principal principal,
        Guid route, Guid eventId, DirectReconciliationRequest request, CancellationToken ct)
    {
        var scope = Scope(principal, ("route", route), ("event", eventId));
        // Serialize the operator observation against the dispatcher and receipt reporter.
        var delivery = (await Rows(tx, """
            SELECT q.destination_id, q.state, e.result_id, e.revision, r.representation_sha256,
                p.receipt_id, p.outcome
            FROM dc.capture_direct_delivery q
            JOIN dc.capture_result_event e USING (tenant_id,facility_id,destination_id,event_id)
            JOIN dc.capture_result_revision r USING (tenant_id,facility_id,destination_id,result_id,revision)
            LEFT JOIN dc.capture_direct_receipt p USING (tenant_id,facility_id,destination_id,event_id)
            WHERE q.tenant_id=@tenant AND q.facility_id=@facility AND q.route_id=@route AND q.event_id=@event
            FOR UPDATE OF q
            """, row => new
        {
            Destination = row.GetGuid(0), State = row.GetString(1), Result = row.GetGuid(2), Revision = row.GetInt32(3),
            Sha256 = row.GetString(4), Receipt = row.IsDBNull(5) ? (Guid?)null : row.GetGuid(5),
            ReceiptOutcome = row.IsDBNull(6) ? null : row.GetString(6)
        }, ct, scope)).SingleOrDefault();
        if (delivery is null)
            return Reply.Error(404, "NOT_FOUND");
        if (delivery.State != request.ExpectedState ||
            delivery.Sha256 != request.ExpectedRepresentationSha256 || delivery.Receipt != request.ExpectedApplicationReceiptId ||
            (request.ExpectedApplicationReceiptId is not null && delivery.ReceiptOutcome != "APPLICATION_CONFIRMED"))
            return Reply.Error(409, "DIRECT_RECONCILIATION_EVIDENCE_CHANGED");

        var recorded = await Rows(tx, """
            INSERT INTO dc.capture_direct_reconciliation (tenant_id,facility_id,destination_id,route_id,event_id,
                case_id,operator_id,result_id,revision,representation_sha256,observed_delivery_state,
                application_receipt_id,action,site_evidence_sha256)
            VALUES (@tenant,@facility,@destination,@route,@event,@case,@operator,@result,@revision,@representation,
                @state,NULLIF(@receipt,'00000000-0000-0000-0000-000000000000'::uuid),@action,@evidence)
            ON CONFLICT DO NOTHING RETURNING recorded_at
            """, row => row.GetDateTime(0), ct, [.. scope, ("destination", delivery.Destination), ("case", request.CaseId),
            ("operator", principal.Actor), ("result", delivery.Result), ("revision", delivery.Revision),
            ("representation", delivery.Sha256), ("state", delivery.State), ("receipt", delivery.Receipt ?? Guid.Empty),
            ("action", request.Action), ("evidence", request.SiteEvidenceSha256)]);
        if (recorded.Count != 1)
            return Reply.Error(409, "DIRECT_RECONCILIATION_CASE_CONFLICT");
        await AuditAsync(tx, principal, request.CaseId, "DIRECT_HIS_RECONCILIATION_RECORDED", ct);
        return Reply.Body(201, new { schemaVersion = "2.0", request.CaseId, eventId, routeId = route,
            request.Action, deliveryState = delivery.State, recordedAtUtc = WireJson.Utc(recorded[0]) });
    }

    internal static async Task<Reply> ReadDirectReconciliationAsync(NpgsqlTransaction tx, Principal principal,
        Guid route, Guid eventId, Guid caseId, CancellationToken ct)
    {
        var row = (await Rows(tx, """
            SELECT action,observed_delivery_state,result_id,revision,representation_sha256,
                application_receipt_id,site_evidence_sha256,recorded_at
            FROM dc.capture_direct_reconciliation
            WHERE tenant_id=@tenant AND facility_id=@facility AND route_id=@route AND event_id=@event AND case_id=@case
            """, r => new
        {
            SchemaVersion = "2.0", CaseId = caseId, EventId = eventId, RouteId = route, Action = r.GetString(0),
            DeliveryState = r.GetString(1), ResultId = r.GetGuid(2), Revision = r.GetInt32(3),
            RepresentationSha256 = r.GetString(4), ApplicationReceiptId = r.IsDBNull(5) ? (Guid?)null : r.GetGuid(5),
            SiteEvidenceSha256 = r.GetString(6), RecordedAtUtc = WireJson.Utc(r.GetDateTime(7))
        }, ct, Scope(principal, ("route", route), ("event", eventId), ("case", caseId)))).SingleOrDefault();
        return row is null ? Reply.Error(404, "NOT_FOUND") : Reply.Body(200, row);
    }
}
