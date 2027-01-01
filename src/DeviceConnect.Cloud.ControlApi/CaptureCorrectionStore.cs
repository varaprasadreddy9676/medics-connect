using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static async Task<Reply> AssertCaptureCorrectionAsync(NpgsqlTransaction tx, Principal principal,
        CaptureCorrectionAssertion request, string key, CancellationToken ct)
    {
        if (!await IssuerGrantedAsync(tx, principal, request.Issuer, ct))
            return Reply.Error(403, "CONTEXT_ISSUER_FORBIDDEN");

        var raw = Guid.Parse(request.RawId);
        var context = Guid.Parse(request.ContextId);
        var issuance = Guid.Parse(request.IssuanceId);
        var scope = Scope(principal, ("raw", raw), ("context", context), ("issuance", issuance),
            ("version", request.ContextVersion), ("issuer", request.Issuer), ("correlation", request.CorrelationSha256));

        // Same lane lock as ingress and technical review, followed by the active issuance row lock.
        var lane = (await Rows(tx, "SELECT dc.lock_capture_policy_lane(@tenant,@facility,@raw)",
            row => row.GetBoolean(0), ct, scope)).Single();
        if (!lane)
            return Reply.Error(404, "CORRECTION_EVIDENCE_UNAVAILABLE");

        var current = (await Rows(tx, """
            SELECT c.context_id FROM dc.context_issuance c
            WHERE c.tenant_id=@tenant AND c.facility_id=@facility AND c.context_id=@context AND c.issuance_id=@issuance
                AND c.issuer=@issuer AND c.current_version=@version AND c.current_state='ACTIVE'
                AND c.correlation_sha256=@correlation AND c.subject_identifier IS NOT NULL
            FOR SHARE OF c
            """, row => row.GetGuid(0), ct, scope)).Count == 1;
        if (!current)
            return Reply.Error(404, "CORRECTION_EVIDENCE_UNAVAILABLE");

        return await IdempotentAsync(tx, principal, "capture.v2.correction_assertion", key, request,
            () => RecordCaptureCorrectionAsync(tx, principal, request, scope, ct), ct);
    }

    private static async Task<Reply> RecordCaptureCorrectionAsync(NpgsqlTransaction tx, Principal principal,
        CaptureCorrectionAssertion request, (string Name, object Value)[] scope, CancellationToken ct)
    {
        var exact = WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(request, WireJson.Options));
        var predecessor = request.Predecessor;
        (string Name, object Value)[] parameters = [..scope, ("actor", principal.Actor), ("fingerprint", exact),
            ("assertion", Guid.NewGuid()), ("attempt", Guid.Parse(request.AttemptId)), ("payload", request.PayloadSha256),
            ("candidate", request.CandidateSha256), ("source_evidence", request.SourceEvidenceSha256),
            ("route", Guid.Parse(predecessor.RouteId)), ("destination", Guid.Parse(predecessor.DestinationId)),
            ("event", Guid.Parse(predecessor.EventId)), ("result", Guid.Parse(predecessor.ResultId)),
            ("revision", predecessor.Revision), ("representation", predecessor.RepresentationSha256),
            ("handoff", Guid.Parse(predecessor.HandoffId)), ("receipt", Guid.Parse(predecessor.ApplicationReceiptId)),
            ("acceptance", Guid.Parse(predecessor.CloudAcceptanceId)), ("signed_evidence", predecessor.ApplicationEvidenceSha256)];

        // Relay API has already authenticated the target CMS and immutably archived this exact evidence.
        // Compare its binding without reading the private signature, target external reference or raw observations.
        var identity = (await Rows(tx, """
            INSERT INTO dc.capture_correction_assertion (tenant_id,facility_id,assertion_id,asserted_by,request_sha256,
                issuer,context_id,issuance_id,context_version,correlation_sha256,raw_id,attempt_id,payload_sha256,
                candidate_sha256,source_evidence_sha256,route_id,destination_id,event_id,result_id,revision,
                representation_sha256,handoff_id,application_receipt_id,cloud_acceptance_id,application_evidence_sha256)
            SELECT @tenant,@facility,@assertion,@actor,@fingerprint,@issuer,@context,@issuance,@version,@correlation,
                @raw,@attempt,@payload,@candidate,@source_evidence,@route,@destination,@event,@result,@revision,
                @representation,@handoff,@receipt,@acceptance,@signed_evidence
            FROM dc.capture_parse_candidate corrected
            JOIN dc.capture_parse_attempt a USING (tenant_id,facility_id,raw_id,attempt_id)
            JOIN dc.capture_parse_job j USING (tenant_id,facility_id,raw_id)
            JOIN dc.captured_raw r USING (tenant_id,facility_id,raw_id)
            JOIN dc.raw_evidence_identity lane USING (tenant_id,facility_id,raw_id)
            JOIN dc.context_issuance i ON (i.tenant_id,i.facility_id,i.context_id) =
                (corrected.tenant_id,corrected.facility_id,corrected.context_id)
            JOIN dc.capture_parse_profile p ON (p.tenant_id,p.facility_id,p.profile_lock) =
                (lane.tenant_id,lane.facility_id,lane.profile_lock)
            JOIN dc.relay_application_receipt signed_receipt ON (signed_receipt.tenant_id,signed_receipt.facility_id,signed_receipt.route_id,signed_receipt.event_id) =
                (corrected.tenant_id,corrected.facility_id,@route,@event)
            JOIN dc.capture_result_revision prior ON (prior.tenant_id,prior.facility_id,prior.destination_id,prior.result_id,prior.revision) =
                (signed_receipt.tenant_id,signed_receipt.facility_id,signed_receipt.destination_id,signed_receipt.result_id,signed_receipt.revision)
            JOIN dc.capture_technical_outcome accepted ON (accepted.tenant_id,accepted.facility_id,accepted.raw_id,accepted.evaluation_id) =
                (prior.tenant_id,prior.facility_id,prior.raw_id,prior.evaluation_id)
            JOIN dc.capture_parse_candidate original ON (original.tenant_id,original.facility_id,original.raw_id,original.attempt_id) =
                (accepted.tenant_id,accepted.facility_id,accepted.raw_id,accepted.attempt_id)
            JOIN dc.raw_evidence_identity old_lane ON (old_lane.tenant_id,old_lane.facility_id,old_lane.raw_id) =
                (original.tenant_id,original.facility_id,original.raw_id)
            CROSS JOIN LATERAL (SELECT convert_from(prior.representation,'UTF8')::jsonb AS body) canonical
            WHERE corrected.tenant_id=@tenant AND corrected.facility_id=@facility AND corrected.raw_id=@raw AND corrected.attempt_id=@attempt
                AND corrected.source_status='CORRECTED' AND corrected.mode='UNSOLICITED'
                AND j.state='HELD' AND j.outcome_code='SOURCE_REVISION_REVIEW_REQUIRED' AND j.candidate_attempt_id=corrected.attempt_id
                AND a.status='HELD' AND a.reason='SOURCE_REVISION_REVIEW_REQUIRED' AND a.profile_lock=lane.profile_lock
                AND corrected.context_id=@context AND corrected.issuance_id=@issuance AND corrected.context_version=@version
                AND corrected.context_issuer=@issuer AND corrected.correlation_sha256=@correlation
                AND (r.context_id,r.context_version,r.session_id,r.receipt_id,r.source_message_id) =
                    (corrected.context_id,corrected.context_version,corrected.session_id,corrected.receipt_id,corrected.source_message_id)
                AND corrected.output_sha256=@candidate AND corrected.payload_sha256=@payload
                AND r.envelope->>'payloadSha256'=@payload AND encode(sha256(r.payload),'hex')=@payload
                AND r.envelope->>'issuanceId'=@issuance::text AND r.envelope->>'correlationSha256'=@correlation
                AND r.command_id IS NULL AND corrected.gateway_received_at_utc=r.envelope->>'receivedAtUtc'
                AND corrected.cloud_received_at=r.received_at
                AND NOT EXISTS (
                    SELECT 1 FROM dc.captured_raw other
                    JOIN dc.raw_evidence_identity other_lane USING (tenant_id,facility_id,raw_id)
                    WHERE (other.tenant_id,other.facility_id,other_lane.assignment_id,other_lane.generation,other.source_message_id) =
                        (r.tenant_id,r.facility_id,lane.assignment_id,lane.generation,r.source_message_id)
                        AND other.raw_id<>r.raw_id AND (other.payload<>r.payload OR other_lane.sequence<lane.sequence)
                )
                AND p.plugin_id='dc.parser.sim-capture' AND p.mapping_version='2.0.0' AND p.revoked_at IS NULL
                AND (a.mapping_version,a.parser_package_version,a.parser_manifest_sha256,a.parser_package_sha256,corrected.context_issuer) =
                    (p.mapping_version,p.package_version,p.parser_manifest_sha256,p.parser_package_sha256,p.context_issuer)
                AND signed_receipt.destination_id=@destination AND signed_receipt.result_id=@result AND signed_receipt.revision=@revision
                AND signed_receipt.representation_sha256=@representation AND signed_receipt.handoff_id=@handoff
                AND signed_receipt.application_receipt_id=@receipt AND signed_receipt.cloud_acceptance_id=@acceptance
                AND signed_receipt.evidence_sha256=@signed_evidence AND signed_receipt.outcome='APPLICATION_CONFIRMED'
                AND accepted.disposition='ELIGIBLE' AND accepted.destination_id=@destination AND original.source_status='FINAL'
                AND (original.context_id,original.issuance_id,original.context_version,original.context_issuer,original.correlation_sha256) =
                    (corrected.context_id,corrected.issuance_id,corrected.context_version,corrected.context_issuer,corrected.correlation_sha256)
                AND original.raw_id<>corrected.raw_id AND original.source_message_id<>corrected.source_message_id
                AND (old_lane.assignment_id,old_lane.generation,old_lane.gateway_id,old_lane.device_id,old_lane.profile_lock) =
                    (lane.assignment_id,lane.generation,lane.gateway_id,lane.device_id,lane.profile_lock)
                AND old_lane.sequence<lane.sequence AND old_lane.protocol='CAPTURE_V2'
                AND prior.representation_sha256=@representation
                AND canonical.body->>'recordType'='SYNTHETIC_CAPTURE'
                AND canonical.body#>>'{panel,code}'='REFERENCE_CAPTURE'
                AND canonical.body#>>'{context,contextId}'=@context::text
                AND canonical.body#>>'{context,issuanceId}'=@issuance::text
                AND canonical.body#>>'{context,revision}'=@version::text
                AND canonical.body#>'{context,identifier}' = jsonb_build_object(
                    'issuer',i.issuer,'type',i.identifier_type,'value',i.external_identifier)
                AND canonical.body#>'{context,subject}' = jsonb_build_object(
                    'issuer',i.subject_issuer,'type','PATIENT','value',i.subject_identifier)
            ON CONFLICT DO NOTHING
            RETURNING assertion_id,recorded_at
            """, row => (Id: row.GetGuid(0), At: row.GetDateTime(1)), ct, parameters)).SingleOrDefault();

        if (identity.Id != Guid.Empty)
        {
            await AuditAsync(tx, principal, identity.Id, "CAPTURE_CORRECTION_ASSERTION_RECORDED", ct);
            return CorrectionRecorded(201, identity.Id, request.RawId, identity.At, exact);
        }

        var existing = (await Rows(tx, """
            SELECT assertion_id,asserted_by,request_sha256,recorded_at
            FROM dc.capture_correction_assertion
            WHERE tenant_id=@tenant AND facility_id=@facility AND raw_id=@raw
            """, row => (Id: row.GetGuid(0), Actor: row.GetGuid(1), Digest: row.GetString(2), At: row.GetDateTime(3)),
            ct, scope)).SingleOrDefault();
        if (existing.Id != Guid.Empty)
            return existing.Actor == principal.Actor && existing.Digest == exact
                ? CorrectionRecorded(200, existing.Id, request.RawId, existing.At, exact)
                : Reply.Error(409, "CORRECTION_ASSERTION_CONFLICT");

        return Reply.Error(404, "CORRECTION_EVIDENCE_UNAVAILABLE");
    }

    private static Reply CorrectionRecorded(int status, Guid assertionId, string rawId, DateTime at, string assertionSha256) =>
        Reply.Body(status, new { schemaVersion = "2.0", assertionId, rawId, state = "ASSERTION_RECORDED_HELD",
            recordedAtUtc = WireJson.Utc(at), assertionSha256 });
}
