using System.Globalization;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Receipts;
using Npgsql;

internal sealed partial class RelayStore
{
    internal Task<IResult> ApplicationReceiptAsync(string fingerprint, string relayPublicKeySha256, RelayGrantExpectation expected, Guid routeId,
        Guid eventId, RelayTargetReceiptSubmissionV2 submission, CancellationToken ct) =>
        ScopedAsync(fingerprint, expected, routeId, async (tx, scope) =>
        {
            var approved = await ReadTargetSignerAsync(tx, scope, ct);
            if (approved is null || submission.DecodeParts() is not { } parts ||
                RelayTargetProof.Verify(submission, approved.CertificateSha256, relayPublicKeySha256, approved.CheckedAt)
                    is not { } receipt)
                return Problem(422, "RELAY_TARGET_PROOF_REFUSED");

            if (receipt.TenantId != scope.Tenant || receipt.FacilityId != scope.Facility || receipt.RelayId != scope.RelayId ||
                receipt.RouteId != scope.RouteId || receipt.DestinationId != scope.Destination ||
                ParseCursor(receipt.GrantEpoch) != scope.Epoch || receipt.EventId != eventId)
                return Problem(404, "RELAY_EVENT_UNAVAILABLE");

            var observed = DateTimeOffset.ParseExact(receipt.ObservedAtUtc, WireJson.UtcFormat,
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
            if (observed < approved.StartsAt || observed >= approved.ExpiresAt)
                return Problem(422, "RELAY_TARGET_PROOF_REFUSED");

            var digest = WireJson.Sha256(submission.Encode());
            var cloudAcceptanceId = Guid.NewGuid();
            var parameters = scope.Bind(("route", scope.RouteId), ("event", eventId), ("relay", scope.RelayId),
                ("epoch", scope.Epoch), ("handoff", receipt.HandoffId), ("result", receipt.ResultId),
                ("revision", receipt.Revision), ("representation", receipt.RepresentationSha256),
                ("target", approved.TargetId), ("certificate", approved.CertificateSha256),
                ("receipt", receipt.ApplicationReceiptId), ("acceptance", cloudAcceptanceId),
                ("attempt", receipt.AttemptId), ("idempotency", receipt.IdempotencyKey), ("outcome", receipt.Outcome),
                ("external", receipt.ExternalCommitRef), ("observed", observed), ("clock_skew", RelayTargetProof.MaximumClockSkew), ("digest", digest),
                ("body", parts.Body), ("signature", parts.Signature));

            await using var insert = Command(tx, """
                INSERT INTO dc.relay_application_receipt (tenant_id,facility_id,route_id,destination_id,event_id,result_id,
                    revision,representation_sha256,relay_id,grant_epoch,handoff_id,target_id,target_certificate_sha256,
                    application_receipt_id,cloud_acceptance_id,attempt_id,idempotency_key,outcome,external_commit_ref,
                    observed_at,evidence_sha256,evidence_body,evidence_signature)
                SELECT h.tenant_id,h.facility_id,h.route_id,h.destination_id,h.event_id,e.result_id,e.revision,
                    r.representation_sha256,h.relay_id,h.grant_epoch,h.handoff_id,@target,@certificate,@receipt,@acceptance,
                    @attempt,@idempotency,@outcome,@external,@observed,@digest,@body,@signature
                FROM dc.relay_handoff h
                JOIN dc.capture_result_event e USING (tenant_id,facility_id,destination_id,event_id)
                JOIN dc.capture_result_revision r USING (tenant_id,facility_id,destination_id,result_id,revision)
                WHERE h.tenant_id=@tenant AND h.facility_id=@facility AND h.route_id=@route AND h.destination_id=@destination
                    AND h.event_id=@event AND h.relay_id=@relay AND h.grant_epoch=@epoch AND h.handoff_id=@handoff
                    AND e.result_id=@result AND e.revision=@revision AND r.representation_sha256=@representation
                    AND h.recorded_at<=@observed + @clock_skew
                ON CONFLICT DO NOTHING RETURNING recorded_at
                """, parameters);
            if (await insert.ExecuteScalarAsync(ct) is DateTime recorded)
                return Accepted(cloudAcceptanceId, recorded, 201);

            await using var prior = Command(tx, """
                SELECT event_id,application_receipt_id,cloud_acceptance_id,recorded_at,evidence_sha256,evidence_body,
                    evidence_signature,relay_id,grant_epoch
                FROM dc.relay_application_receipt
                WHERE tenant_id=@tenant AND facility_id=@facility AND route_id=@route AND destination_id=@destination
                    AND (event_id=@event OR application_receipt_id=@receipt)
                """, parameters);
            await using var row = await prior.ExecuteReaderAsync(ct);
            if (!await row.ReadAsync(ct))
                return Problem(404, "RELAY_APPLICATION_HANDOFF_UNAVAILABLE");
            return row.GetGuid(0) == eventId && row.GetGuid(1) == receipt.ApplicationReceiptId &&
                row.GetString(4) == digest && row.GetFieldValue<byte[]>(5).AsSpan().SequenceEqual(parts.Body) &&
                row.GetFieldValue<byte[]>(6).AsSpan().SequenceEqual(parts.Signature) &&
                row.GetGuid(7) == scope.RelayId && row.GetInt64(8) == scope.Epoch
                ? Accepted(row.GetGuid(2), row.GetDateTime(3), 200) : Problem(409, "RELAY_APPLICATION_RECEIPT_CONFLICT");

            IResult Accepted(Guid acceptanceId, DateTime recordedAt, int status) => Results.Json(
                new RelayTargetReceiptAcceptanceV2("2.0", "APPLICATION_RECEIPT_RECORDED", eventId, receipt.ApplicationReceiptId,
                    acceptanceId, digest, WireJson.Utc(recordedAt)), WireJson.Options, statusCode: status);
        }, ct);

    private static async Task<TargetSigner?> ReadTargetSignerAsync(NpgsqlTransaction tx, Route scope, CancellationToken ct)
    {
        await using var query = Command(tx, "SELECT * FROM dc.lock_relay_target_signer(@tenant,@facility,@route)",
            scope.Bind(("route", scope.RouteId)));
        await using var rows = await query.ExecuteReaderAsync(ct);
        if (!await rows.ReadAsync(ct))
            return null;
        var signer = new TargetSigner(rows.GetGuid(0), rows.GetString(1), rows.GetDateTime(2), rows.GetDateTime(3),
            rows.GetDateTime(4));
        return await rows.ReadAsync(ct) ? null : signer;
    }

    private sealed record TargetSigner(Guid TargetId, string CertificateSha256, DateTimeOffset StartsAt,
        DateTimeOffset ExpiresAt, DateTimeOffset CheckedAt);
}
