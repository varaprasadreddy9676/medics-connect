using System.Text.Json;
using DeviceConnect.Cloud.CaptureWorker;
using DeviceConnect.Contracts;

internal static class CaptureCorrectionSmoke
{
    internal static async Task ProveAsync(ReviewStore store, CaptureWorkerScope scope, string issuer, Guid priorRaw, Guid raw,
        Func<string, (string Name, object Value)[], Task> sql,
        Func<string, (string Name, object Value)[], Task<object?>> scalar, CancellationToken ct)
    {
        const string tokenIssuer = "https://id.test.invalid/realms/capture";
        const string subject = "synthetic-correction-source";
        const string permission = "capture:assert-correction";
        var actor = Guid.NewGuid();
        var route = Guid.NewGuid();
        var relay = Guid.NewGuid();
        var target = Guid.NewGuid();
        var handoff = Guid.NewGuid();
        var receipt = Guid.NewGuid();
        var acceptance = Guid.NewGuid();
        var otherFacility = Guid.NewGuid();
        var otherTenant = Guid.NewGuid();
        (string Name, object Value)[] parameters = [("tenant", scope.TenantId), ("facility", scope.FacilityId),
            ("foreign_tenant", otherTenant), ("foreign_facility", otherFacility), ("foreign_actor", Guid.NewGuid()),
            ("actor", actor), ("token_issuer", tokenIssuer), ("subject", subject), ("scope", permission),
            ("issuer", issuer), ("prior_raw", priorRaw), ("raw", raw), ("route", route), ("relay", relay),
            ("target", target), ("handoff", handoff), ("receipt", receipt), ("acceptance", acceptance),
            ("signer_digest", new string('a', 64)), ("evidence", new string('b', 64)), ("source", new string('c', 64)),
            ("attempt", Guid.NewGuid()), ("idempotency", new string('d', 64))];

        // Stand in for the Relay API's existing authenticated CMS acceptance, which has its own integration proof.
        // The result, event, corrected capture and both parser attempts are created by the normal smoke flow.
        await sql("""
            INSERT INTO dc.facility (tenant_id,facility_id) VALUES (@foreign_tenant,@foreign_facility);
            INSERT INTO dc.control_principal (tenant_id,facility_id,actor_id,issuer,subject,actor_kind,allowed_scopes)
            VALUES (@tenant,@facility,@actor,@token_issuer,@subject,'CONTEXT_CLIENT',ARRAY[@scope]),
                (@foreign_tenant,@foreign_facility,@foreign_actor,@token_issuer,@subject,'CONTEXT_CLIENT',ARRAY[@scope]);
            INSERT INTO dc.context_issuer_grant (tenant_id,facility_id,actor_id,issuer)
            VALUES (@foreign_tenant,@foreign_facility,@foreign_actor,@issuer);
            INSERT INTO dc.relay_identity (tenant_id,facility_id,relay_id,active) VALUES (@tenant,@facility,@relay,true);
            INSERT INTO dc.relay_route (tenant_id,facility_id,route_id,destination_id,enabled)
            SELECT tenant_id,facility_id,@route,destination_id,true FROM dc.capture_result_revision
            WHERE tenant_id=@tenant AND facility_id=@facility AND raw_id=@prior_raw;
            INSERT INTO dc.relay_route_grant (tenant_id,facility_id,route_id,relay_id,grant_epoch,starts_at,expires_at)
            VALUES (@tenant,@facility,@route,@relay,1,now()-interval '1 minute',now()+interval '10 minutes');
            INSERT INTO dc.relay_handoff (tenant_id,facility_id,route_id,destination_id,event_id,relay_id,grant_epoch,handoff_id,request_sha256)
            SELECT e.tenant_id,e.facility_id,@route,e.destination_id,e.event_id,@relay,1,@handoff,@idempotency
            FROM dc.capture_result_event e JOIN dc.capture_result_revision r USING (tenant_id,facility_id,destination_id,result_id,revision)
            WHERE r.tenant_id=@tenant AND r.facility_id=@facility AND r.raw_id=@prior_raw;
            INSERT INTO dc.relay_target_signer (tenant_id,facility_id,route_id,target_id,certificate_sha256,starts_at,expires_at,approved_by)
            VALUES (@tenant,@facility,@route,@target,@signer_digest,now()-interval '1 minute',now()+interval '10 minutes',@actor);
            """, parameters);

        var requestText = (string)(await scalar("""
            SELECT jsonb_build_object(
                'schemaVersion','2.0','issuer',c.context_issuer,'contextId',c.context_id,'issuanceId',c.issuance_id,
                'contextVersion',c.context_version,'correlationSha256',c.correlation_sha256,'rawId',c.raw_id,
                'attemptId',c.attempt_id,'payloadSha256',c.payload_sha256,'candidateSha256',c.output_sha256,
                'sourceEvidenceSha256',@source,'predecessor',jsonb_build_object(
                    'routeId',h.route_id,'destinationId',h.destination_id,'eventId',h.event_id,'resultId',e.result_id,
                    'revision',e.revision,'representationSha256',r.representation_sha256,'handoffId',h.handoff_id,
                    'applicationReceiptId',@receipt,'cloudAcceptanceId',@acceptance,'applicationEvidenceSha256',@evidence))::text
            FROM dc.capture_parse_candidate c
            JOIN dc.relay_handoff h ON (h.tenant_id,h.facility_id,h.route_id)=(c.tenant_id,c.facility_id,@route)
            JOIN dc.capture_result_event e ON (e.tenant_id,e.facility_id,e.destination_id,e.event_id) =
                (h.tenant_id,h.facility_id,h.destination_id,h.event_id)
            JOIN dc.capture_result_revision r ON (r.tenant_id,r.facility_id,r.destination_id,r.result_id,r.revision) =
                (e.tenant_id,e.facility_id,e.destination_id,e.result_id,e.revision)
            WHERE c.tenant_id=@tenant AND c.facility_id=@facility AND c.raw_id=@raw AND r.raw_id=@prior_raw
            """, parameters) ?? throw new InvalidOperationException("Missing fixture predecessor."));
        var request = JsonSerializer.Deserialize<CaptureCorrectionAssertion>(requestText, WireJson.Options)!;
        Check(request.IsValid(), "canonical request schema");
        Check(!(request with { RawId = "A0000000-0000-0000-0000-000000000001" }).IsValid(),
            "noncanonical ID refusal");
        Check(!(request with { Predecessor = request.Predecessor with { Revision = 2 } }).IsValid(), "pending revision refusal");

        var identity = new TokenActor(tokenIssuer, subject, [permission], scope.FacilityId);
        Task<Reply> Submit(string key, CaptureCorrectionAssertion body, TokenActor? caller = null) =>
            store.ScopedAsync(caller ?? identity, permission, "CONTEXT_CLIENT",
                (tx, p) => ReviewStore.AssertCaptureCorrectionAsync(tx, p, body, key, ct), ct);
        Check((await Submit("source-grant-missing", request)).Status == 403, "issuer grant required");
        await sql("""
            INSERT INTO dc.context_issuer_grant (tenant_id,facility_id,actor_id,issuer) VALUES (@tenant,@facility,@actor,@issuer);
            """, parameters);
        Check((await Submit("scope-missing", request, identity with { Scopes = ["context:write"] })).Status == 403,
            "separate scope required");
        Check((await Submit("foreign", request, identity with { Facility = otherFacility })).Status == 404,
            "second facility cannot reference owned evidence");
        Check((await Submit("transport-only", request)).Status == 404, "transport handoff is insufficient");

        await sql("""
            INSERT INTO dc.relay_application_receipt(tenant_id,facility_id,route_id,destination_id,event_id,result_id,
                revision,representation_sha256,relay_id,grant_epoch,handoff_id,target_id,target_certificate_sha256,
                application_receipt_id,cloud_acceptance_id,attempt_id,idempotency_key,outcome,external_commit_ref,
                observed_at,evidence_sha256,evidence_body,evidence_signature)
            SELECT h.tenant_id,h.facility_id,h.route_id,h.destination_id,h.event_id,e.result_id,e.revision,
                r.representation_sha256,h.relay_id,h.grant_epoch,h.handoff_id,@target,@signer_digest,@receipt,@acceptance,
                @attempt,@idempotency,'APPLICATION_CONFIRMED','synthetic-fixture-commit',now(),@evidence,decode('01','hex'),decode('02','hex')
            FROM dc.relay_handoff h
            JOIN dc.capture_result_event e USING (tenant_id,facility_id,destination_id,event_id)
            JOIN dc.capture_result_revision r USING (tenant_id,facility_id,destination_id,result_id,revision)
            WHERE h.tenant_id=@tenant AND h.facility_id=@facility AND h.route_id=@route
            """, parameters);

        Check((await Submit("wrong-signed-digest", request with
        {
            Predecessor = request.Predecessor with { ApplicationEvidenceSha256 = new string('e', 64) }
        })).Status == 404, "wrong signed evidence digest refused");
        Check((await Submit("wrong-correlation", request with { CorrelationSha256 = new string('e', 64) })).Status == 404,
            "wrong issuance correlation refused");
        Check((await Submit("wrong-candidate", request with { CandidateSha256 = new string('e', 64) })).Status == 404,
            "wrong corrected attempt digest refused");

        var created = await Submit("assert-correction", request);
        var replay = await Submit("assert-correction", request);
        var replayOtherKey = await Submit("assert-correction-other", request);
        Check(created.Status == 201 && replay.Status == 200 && replayOtherKey.Status == 200 &&
            created.Payload is { } safe && safe.GetProperty("state").GetString() == "ASSERTION_RECORDED_HELD" &&
            safe.GetProperty("assertionId").GetGuid() == replay.Payload!.Value.GetProperty("assertionId").GetGuid() &&
            safe.GetProperty("assertionId").GetGuid() == replayOtherKey.Payload!.Value.GetProperty("assertionId").GetGuid() &&
            safe.EnumerateObject().Count() == 5, "one safe immutable assertion and idempotent status");
        Check((await Submit("assert-correction", request with { SourceEvidenceSha256 = new string('e', 64) })).Status == 409,
            "changed source assertion cannot replace the original");
        Check(await scalar("""
            SELECT EXISTS (
                SELECT 1 FROM dc.capture_parse_job WHERE tenant_id=@tenant AND facility_id=@facility AND raw_id=@raw
                    AND state='HELD' AND outcome_code='SOURCE_REVISION_REVIEW_REQUIRED'
            ) AND NOT EXISTS (
                SELECT 1 FROM dc.capture_result_revision WHERE tenant_id=@tenant AND facility_id=@facility AND raw_id=@raw
            ) AND (SELECT count(*) FROM dc.capture_correction_assertion WHERE tenant_id=@tenant AND facility_id=@facility)=1
              AND (SELECT count(*) FROM dc.audit WHERE tenant_id=@tenant AND facility_id=@facility
                  AND code='CAPTURE_CORRECTION_ASSERTION_RECORDED')=1
            """, parameters) is true, "no publication or hold transition and one authoritative audit record");
        Console.WriteLine("PASS scoped correction assertion intake and stable exact replay.");
    }

    private static void Check(bool passed, string assertion)
    {
        if (!passed)
            throw new InvalidOperationException("Correction intake: " + assertion);
    }
}
