using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static async Task<Reply> RecordDirectCaptureReceiptAsync(NpgsqlTransaction tx, Principal principal,
        Guid eventId, byte[] exactProof, CancellationToken ct)
    {
        if (principal.Destination is not { } destination)
            return Reply.Error(404, "NOT_FOUND");

        var scope = Scope(principal, ("destination", destination), ("event", eventId));
        var matches = await Rows(tx, """
            SELECT q.route_id, q.state, r.application_signer_certificate, r.application_signer_sha256,
                e.result_id, e.revision, v.representation_sha256
            FROM dc.capture_direct_delivery q
            JOIN dc.capture_direct_route r USING (tenant_id,facility_id,destination_id,route_id)
            JOIN dc.destination d USING (tenant_id,facility_id,destination_id)
            JOIN dc.capture_result_event e USING (tenant_id,facility_id,destination_id,event_id)
            JOIN dc.capture_result_revision v USING (tenant_id,facility_id,destination_id,result_id,revision)
            WHERE q.tenant_id=@tenant AND q.facility_id=@facility AND q.destination_id=@destination AND q.event_id=@event
                AND q.route_id=r.route_id AND r.enabled AND d.enabled
            FOR UPDATE OF q
            """, row => new DirectReceiptEvent(row.GetGuid(0), row.GetString(1), row.GetFieldValue<byte[]>(2),
            row.GetString(3), row.GetGuid(4), row.GetInt32(5), row.GetString(6)), ct, scope);
        if (matches.Count != 1)
            return Reply.Error(404, "NOT_FOUND");

        var claim = matches[0];
        DirectCaptureReceiptV2? receipt = null;
        if (WireJson.Sha256(claim.Certificate) == claim.CertificateSha256)
        {
            try
            {
                using var certificate = X509CertificateLoader.LoadCertificate(claim.Certificate);
                receipt = DirectCaptureReceiptProof.Verify(exactProof, certificate, DateTimeOffset.UtcNow);
            }
            catch (CryptographicException)
            {
                return Reply.Error(422, "DIRECT_CAPTURE_PROOF_REFUSED");
            }
        }
        if (receipt is null)
            return Reply.Error(422, "DIRECT_CAPTURE_PROOF_REFUSED");
        if (receipt.TenantId != principal.Tenant || receipt.FacilityId != principal.Facility || receipt.DestinationId != destination ||
            receipt.RouteId != claim.Route || receipt.EventId != eventId || receipt.ResultId != claim.Result ||
            receipt.Revision != claim.Revision || receipt.RepresentationSha256 != claim.RepresentationSha256)
            return Reply.Error(404, "NOT_FOUND");

        var digest = WireJson.Sha256(exactProof);
        var previouslyAccepted = await Rows(tx, """
            SELECT event_id, receipt_id, cloud_acceptance_id, evidence_sha256, evidence, recorded_at
            FROM dc.capture_direct_receipt
            WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination
                AND (event_id=@event OR receipt_id=@receipt)
            """, row => new PriorDirectReceipt(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2), row.GetString(3),
            row.GetFieldValue<byte[]>(4), row.GetDateTime(5)), ct, [.. scope, ("receipt", receipt.ApplicationReceiptId)]);
        if (previouslyAccepted.Count > 0)
        {
            if (previouslyAccepted is [var prior] && prior.Event == eventId && prior.Receipt == receipt.ApplicationReceiptId &&
                prior.Digest == digest && exactProof.AsSpan().SequenceEqual(prior.Proof))
                return Accepted(200, prior.Acceptance, prior.RecordedAt);
            return Reply.Error(409, "DIRECT_CAPTURE_RECEIPT_CONFLICT");
        }
        if (claim.State is not ("LEASED" or "PENDING" or "TRANSPORT_ACCEPTED" or "UNCERTAIN"))
            return Reply.Error(409, "DIRECT_CAPTURE_RECEIPT_CONFLICT");

        var observed = DateTimeOffset.ParseExact(receipt.ObservedAtUtc, WireJson.UtcFormat, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal);
        var state = receipt.Type == DirectCaptureReceiptV2.ApplicationConfirmed
            ? "APPLICATION_CONFIRMED" : "APPLICATION_REJECTED";
        var cloudAcceptanceId = Guid.NewGuid();
        var inserted = await Rows(tx, """
            INSERT INTO dc.capture_direct_receipt (tenant_id,facility_id,destination_id,event_id,attempt_id,receipt_id,
                cloud_acceptance_id,external_commit_id,observed_at,evidence,evidence_sha256,outcome,rejection_code)
            SELECT a.tenant_id,a.facility_id,a.destination_id,a.event_id,a.attempt_id,@receipt,@acceptance,
                NULLIF(@commit,'00000000-0000-0000-0000-000000000000'::uuid),
                @observed,@evidence,@digest,@state,NULLIF(@reject,'')
            FROM dc.capture_direct_attempt a
            LEFT JOIN dc.capture_direct_attempt_outcome o USING (tenant_id,facility_id,destination_id,event_id,attempt_id)
            WHERE a.tenant_id=@tenant AND a.facility_id=@facility AND a.destination_id=@destination AND a.event_id=@event
                AND a.attempt_id=@attempt AND a.started_at<=@observed + interval '2 minutes'
                AND (o.code IS NULL OR o.code IN ('HTTP_TRANSPORT_ACCEPTED','HTTP_NO_RESPONSE','HTTP_REMOTE_FAILURE'))
            ON CONFLICT DO NOTHING RETURNING recorded_at
            """, row => row.GetDateTime(0), ct, [.. scope, ("attempt", receipt.AttemptId), ("receipt", receipt.ApplicationReceiptId),
            ("acceptance", cloudAcceptanceId), ("commit", receipt.ExternalCommitId ?? Guid.Empty),
            ("state", state), ("reject", receipt.RejectionCode ?? string.Empty), ("observed", observed),
            ("evidence", exactProof), ("digest", digest)]);
        if (inserted.Count != 1)
            return Reply.Error(409, "DIRECT_CAPTURE_RECEIPT_CONFLICT");

        await Execute(tx, """
            UPDATE dc.capture_direct_delivery SET state=@state, lease_token=NULL, lease_expires_at=NULL, last_error=NULL
            WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination AND event_id=@event
            """, ct, [.. scope, ("state", state)]);
        await AuditAsync(tx, principal, eventId, receipt.Type, ct);
        return Accepted(201, cloudAcceptanceId, inserted[0]);

        Reply Accepted(int status, Guid accepted, DateTimeOffset time) => Reply.Body(status,
            new DirectCaptureReceiptAcceptanceV2("2.0", "APPLICATION_RECEIPT_RECORDED", eventId, receipt.ApplicationReceiptId,
                accepted, digest, WireJson.Utc(time)));
    }

    private sealed record DirectReceiptEvent(Guid Route, string State, byte[] Certificate, string CertificateSha256,
        Guid Result, int Revision, string RepresentationSha256);
    private sealed record PriorDirectReceipt(Guid Event, Guid Receipt, Guid Acceptance, string Digest, byte[] Proof,
        DateTime RecordedAt);
}
