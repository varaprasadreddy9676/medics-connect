using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static async Task<Reply> ReadCaptureOperatorResultAsync(NpgsqlTransaction tx, Principal principal,
        Guid commandId, CancellationToken ct)
    {
        var rows = await Rows(tx, """
            SELECT r.representation,r.representation_sha256,r.result_id,r.revision,raw.raw_id,raw.receipt_id,
                command.context_id,issuance.issuance_id,command.context_version,o.evaluation_id,o.attempt_id,o.evidence_sha256,
                command.session_id,candidate.right_lexeme,candidate.left_lexeme,candidate.source_captured_at_utc,evidence.captured_at_utc
            FROM dc.capture_command command
            JOIN dc.capture_command_event issued USING (tenant_id,facility_id,command_id)
            JOIN dc.capture_evidence evidence USING (tenant_id,facility_id,command_id)
            JOIN dc.captured_raw raw ON (raw.tenant_id,raw.facility_id,raw.raw_id) =
                (evidence.tenant_id,evidence.facility_id,evidence.raw_id)
            JOIN dc.context_issuance issuance ON (issuance.tenant_id,issuance.facility_id,issuance.context_id) =
                (command.tenant_id,command.facility_id,command.context_id)
            JOIN dc.capture_parse_job job ON (job.tenant_id,job.facility_id,job.raw_id) = (raw.tenant_id,raw.facility_id,raw.raw_id)
            JOIN dc.capture_result_revision r ON (r.tenant_id,r.facility_id,r.raw_id) = (raw.tenant_id,raw.facility_id,raw.raw_id)
            JOIN dc.capture_technical_outcome o ON (o.tenant_id,o.facility_id,o.raw_id,o.evaluation_id) =
                (r.tenant_id,r.facility_id,r.raw_id,r.evaluation_id)
            JOIN dc.capture_parse_candidate candidate ON (candidate.tenant_id,candidate.facility_id,candidate.raw_id,candidate.attempt_id) =
                (o.tenant_id,o.facility_id,o.raw_id,o.attempt_id)
            JOIN dc.capture_result_event published ON (published.tenant_id,published.facility_id,published.destination_id,
                published.result_id,published.revision) = (r.tenant_id,r.facility_id,r.destination_id,r.result_id,r.revision)
            JOIN dc.destination destination ON (destination.tenant_id,destination.facility_id,destination.destination_id) =
                (r.tenant_id,r.facility_id,r.destination_id)
            WHERE command.tenant_id=@tenant AND command.facility_id=@facility AND command.command_id=@command
                AND command.state='COMPLETED'
                AND issued.event_id=command.command_id AND issued.version=1 AND issued.state='REQUESTED'
                AND issued.reason_code='OPERATOR_REQUEST' AND issued.actor_id=@actor
                AND (raw.command_id,raw.session_id,raw.context_id,raw.context_version) =
                    (command.command_id,command.session_id,command.context_id,command.context_version)
                AND raw.envelope->>'issuanceId'=issuance.issuance_id::text
                AND raw.envelope->>'correlationSha256'=evidence.correlation_sha256
                AND issuance.correlation_sha256=evidence.correlation_sha256
                AND issuance.current_state='ACTIVE' AND issuance.current_version=command.context_version
                AND job.state='DONE' AND job.outcome_code='AWAITING_POLICY' AND job.candidate_attempt_id=o.attempt_id
                AND o.disposition='ELIGIBLE' AND o.destination_id=r.destination_id AND o.observed_context_active
                AND (o.observed_context_id,o.observed_issuance_id,o.observed_context_version,o.observed_context_issuer) =
                    (command.context_id,issuance.issuance_id,command.context_version,issuance.issuer)
                AND o.evidence_sha256=raw.envelope->>'payloadSha256' AND r.revision=1 AND destination.enabled
                AND (candidate.command_id,candidate.session_id,candidate.context_id,candidate.issuance_id,candidate.context_version) =
                    (command.command_id,command.session_id,command.context_id,issuance.issuance_id,command.context_version)
                AND candidate.mode='ON_DEMAND' AND candidate.source_status='FINAL' AND candidate.receipt_id=raw.receipt_id
                AND candidate.output_sha256=o.candidate_sha256 AND candidate.payload_sha256=o.evidence_sha256
                AND candidate.gateway_received_at_utc=evidence.captured_at_utc
            LIMIT 2
            """, row => new CaptureOperatorResultEvidence(row.GetFieldValue<byte[]>(0), row.GetString(1), row.GetGuid(2),
                row.GetInt32(3), row.GetGuid(4), row.GetGuid(5), row.GetGuid(6), row.GetGuid(7), row.GetInt32(8),
                row.GetGuid(9), row.GetGuid(10), row.GetString(11), row.GetGuid(12), row.GetString(13), row.GetString(14),
                row.IsDBNull(15) ? null : row.GetString(15), row.GetString(16)),
            ct, Scope(principal, ("actor", principal.Actor), ("command", commandId)));
        if (rows is not [var published] || WireJson.Sha256(published.Representation) != published.RepresentationSha256)
            return Reply.Error(404, "NOT_FOUND");

        CanonicalCaptureV2? result;
        try
        {
            result = JsonSerializer.Deserialize<CanonicalCaptureV2>(published.Representation, WireJson.Options);
        }
        catch (JsonException)
        {
            return Reply.Error(404, "NOT_FOUND");
        }

        if (result is not { SchemaVersion: "2.0", RecordType: "SYNTHETIC_CAPTURE", Context: { } context,
                Panel: { Code: "REFERENCE_CAPTURE", Observations: [var right, var left] }, Source: { } source,
                Decision: { Disposition: "TECHNICALLY_ELIGIBLE" } decision } ||
            right != CanonicalCaptureObservationV2.ReferenceDecimal(1, "R", "RIGHT", published.RightLexeme) ||
            left != CanonicalCaptureObservationV2.ReferenceDecimal(2, "L", "LEFT", published.LeftLexeme) ||
            result.ResultId != published.ResultId || result.Revision != published.Revision || source.CommandId != commandId ||
            source is not { Mode: "ON_DEMAND", Status: "FINAL" } || source.DeviceSessionId != published.SessionId ||
            source.GatewayReceivedAtUtc != published.GatewayReceivedAtUtc ||
            source.RawId != published.RawId || source.ReceiptId != published.ReceiptId || source.ParseAttemptId != published.AttemptId ||
            source.PayloadSha256 != published.PayloadSha256 || decision.EvidenceSha256 != published.PayloadSha256 ||
            context.ContextId != published.ContextId || context.IssuanceId != published.IssuanceId ||
            context.Revision != published.ContextVersion || decision.EvaluationId != published.EvaluationId)
            return Reply.Error(404, "NOT_FOUND");

        var expectedTimestamp = published.SourceObservedAtUtc is { } asserted
            ? new CanonicalCaptureTimestampV2("DEVICE_ASSERTED", asserted, "MILLISECOND") : new("UNAVAILABLE", null, null);
        if (source.DeviceAssertedCapture != expectedTimestamp)
            return Reply.Error(404, "NOT_FOUND");

        await AuditAsync(tx, principal, published.ResultId, "OPERATOR_CAPTURE_RESULT_ACCESSED", ct);
        return Reply.Body(200, new
        {
            schemaVersion = "2.0", commandId, published.ResultId, published.Revision, published.RepresentationSha256,
            observations = result.Panel.Observations.Select(observation => new
            {
                observation.Position, observation.SourceField, observation.Laterality, observation.ValueOriginal,
                observation.UnitProfileDeclared
            }).ToArray(),
            published.SourceObservedAtUtc
        });
    }

    private sealed record CaptureOperatorResultEvidence(byte[] Representation, string RepresentationSha256, Guid ResultId,
        int Revision, Guid RawId, Guid ReceiptId, Guid ContextId, Guid IssuanceId, int ContextVersion,
        Guid EvaluationId, Guid AttemptId, string PayloadSha256, Guid SessionId, string RightLexeme, string LeftLexeme,
        string? SourceObservedAtUtc, string GatewayReceivedAtUtc);
}
