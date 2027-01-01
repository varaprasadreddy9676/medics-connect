using System.Text.Json;
using DeviceConnect.Cloud.CaptureWorker;
using DeviceConnect.Contracts;

internal static class CaptureCorrectionSmoke
{
    internal static async Task ProveAsync(ReviewStore store, CaptureWorkerScope scope, string issuer, Guid priorRaw, Guid raw,
        Func<string, (string Name, object Value)[], Task> sql,
        Func<string, (string Name, object Value)[], Task<object?>> scalar, CancellationToken ct,
        bool provePublication = false)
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
            ("attempt", Guid.NewGuid()), ("idempotency", new string('d', 64)),
            ("approver", Guid.NewGuid()), ("manual_policy", Guid.NewGuid())];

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
        var assertionDigest = WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(request, WireJson.Options));
        Check(created.Status == 201 && replay.Status == 200 && replayOtherKey.Status == 200 &&
            created.Payload is { } safe && safe.GetProperty("state").GetString() == "ASSERTION_RECORDED_HELD" &&
            safe.GetProperty("assertionId").GetGuid() == replay.Payload!.Value.GetProperty("assertionId").GetGuid() &&
            safe.GetProperty("assertionId").GetGuid() == replayOtherKey.Payload!.Value.GetProperty("assertionId").GetGuid() &&
            safe.GetProperty("assertionSha256").GetString() == assertionDigest &&
            replay.Payload.Value.GetProperty("assertionSha256").GetString() == assertionDigest &&
            replayOtherKey.Payload.Value.GetProperty("assertionSha256").GetString() == assertionDigest &&
            safe.EnumerateObject().Count() == 6, "one safe immutable assertion, reviewer digest and idempotent status");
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
        if (provePublication)
            await ProvePublicationAsync(store, request, created.Payload!.Value, parameters, sql, scalar, ct);
        Console.WriteLine("PASS scoped correction assertion intake and stable exact replay.");
    }

    private static async Task ProvePublicationAsync(ReviewStore store, CaptureCorrectionAssertion request,
        JsonElement assertionReply, (string Name, object Value)[] parameters,
        Func<string, (string Name, object Value)[], Task> sql,
        Func<string, (string Name, object Value)[], Task<object?>> scalar, CancellationToken ct)
    {
        var assertionId = assertionReply.GetProperty("assertionId").GetGuid();
        var assertionDigest = assertionReply.GetProperty("assertionSha256").GetString()!;
        const string approvalIssuer = "https://id.test.invalid/realms/capture";
        const string approvalSubject = "synthetic-correction-approver";
        await sql("""
            INSERT INTO dc.control_principal (tenant_id,facility_id,actor_id,issuer,subject,actor_kind,allowed_scopes)
            VALUES (@tenant,@facility,@approver,@approval_issuer,@approval_subject,'HUMAN',ARRAY['technical:approve']);
            INSERT INTO dc.capture_technical_policy
                (tenant_id,facility_id,policy_id,version,device_id,profile_lock,mapping_version,context_issuer,
                    destination_id,mode,effective_from,expires_at,approved_by)
            SELECT @tenant,@facility,@manual_policy,1,lane.device_id,lane.profile_lock,'2.0.0',candidate.context_issuer,
                prior.destination_id,'MANUAL',clock_timestamp()-interval '1 minute',
                clock_timestamp()+interval '10 minutes',@approver
            FROM dc.capture_parse_candidate candidate
            JOIN dc.raw_evidence_identity lane USING (tenant_id,facility_id,raw_id)
            JOIN dc.capture_result_revision prior ON
                (prior.tenant_id,prior.facility_id,prior.raw_id)=(candidate.tenant_id,candidate.facility_id,@prior_raw)
            WHERE candidate.tenant_id=@tenant AND candidate.facility_id=@facility AND candidate.raw_id=@raw;
            """, [..parameters, ("approval_issuer", approvalIssuer), ("approval_subject", approvalSubject)]);

        var savedOriginal = (byte[])(await scalar("""
            SELECT representation FROM dc.capture_result_revision
            WHERE tenant_id=@tenant AND facility_id=@facility AND result_id=@result AND revision=1
            """, [..parameters, ("result", Guid.Parse(request.Predecessor.ResultId))])
            ?? throw new InvalidOperationException("Missing immutable predecessor revision."));
        var beforeCursor = Convert.ToInt64(await scalar("""
            SELECT COALESCE(MAX(cursor),0) FROM dc.capture_result_event
            WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination
            """, [..parameters, ("destination", Guid.Parse(request.Predecessor.DestinationId))]),
            System.Globalization.CultureInfo.InvariantCulture);

        var approver = new TokenActor(approvalIssuer, approvalSubject, ["technical:approve"],
            (Guid)parameters.Single(x => x.Name == "facility").Value);
        Task<Reply> Approve(string key, CaptureCorrectionApproval body, TokenActor? caller = null) =>
            store.ScopedAsync(caller ?? approver, "technical:approve", "HUMAN",
                (tx, principal) => ReviewStore.ApproveCaptureCorrectionAsync(tx, principal, assertionId, body, key, ct), ct);

        var body = new CaptureCorrectionApproval(assertionDigest, "Approved verified corrected source revision.");
        Check((await Approve("correction-publication-scope", body,
            approver with { Scopes = ["technical:review"] })).Status == 403, "separate technical approval scope required");
        Check((await Approve("correction-publication-stale", body with { ExpectedAssertionSha256 = new string('e', 64) })).Status == 409,
            "stale assertion digest refused");
        const string setRouteAvailability = """
            UPDATE dc.relay_route SET enabled=@enabled
            WHERE tenant_id=@tenant AND facility_id=@facility AND route_id=@route
            """;
        await sql(setRouteAvailability, [..parameters, ("enabled", false)]);
        Check((await Approve("correction-publication-disabled-route", body)).Status == 409,
            "disabled private relay route refuses publication");
        await sql(setRouteAvailability, [..parameters, ("enabled", true)]);
        var published = await Approve("correction-publication", body);
        var replay = await Approve("correction-publication-replay", body);
        Check(published.Status == 201 && replay.Status == 200 &&
            published.Payload!.Value.GetProperty("resultId").GetGuid() == Guid.Parse(request.Predecessor.ResultId) &&
            published.Payload.Value.GetProperty("revision").GetInt32() == 2 &&
            published.Payload.Value.GetProperty("eventId").GetGuid() == replay.Payload!.Value.GetProperty("eventId").GetGuid() &&
            published.Payload.Value.GetProperty("eventId").GetGuid() != Guid.Parse(request.Predecessor.EventId) &&
            published.Payload.Value.GetProperty("cursor").GetString() == replay.Payload.Value.GetProperty("cursor").GetString(),
            "one revision-2 publication with stable exact replay");

        var originalAfter = (byte[])(await scalar("""
            SELECT representation FROM dc.capture_result_revision
            WHERE tenant_id=@tenant AND facility_id=@facility AND result_id=@result AND revision=1
            """, [..parameters, ("result", Guid.Parse(request.Predecessor.ResultId))])
            ?? throw new InvalidOperationException("Original revision disappeared."));
        var revisionTwo = (byte[])(await scalar("""
            SELECT representation FROM dc.capture_result_revision
            WHERE tenant_id=@tenant AND facility_id=@facility AND result_id=@result AND revision=2
                AND correction_assertion_id=@assertion
            """, [..parameters, ("result", Guid.Parse(request.Predecessor.ResultId)), ("assertion", assertionId)])
            ?? throw new InvalidOperationException("Missing corrected revision."));
        var corrected = JsonSerializer.Deserialize<CanonicalCaptureV2>(revisionTwo, WireJson.Options);
        Check(savedOriginal.SequenceEqual(originalAfter) && corrected is { Revision: 2,
                Decision.Disposition: CanonicalCaptureEventV2.CorrectedDisposition, Correction: not null } &&
            corrected.ResultId == Guid.Parse(request.Predecessor.ResultId) && corrected.Source.RawId == Guid.Parse(request.RawId) &&
            corrected.Correction.AssertionId == assertionId && corrected.Correction.AssertionSha256 == assertionDigest &&
            corrected.Correction.RouteId == Guid.Parse(request.Predecessor.RouteId) &&
            corrected.Correction.DestinationId == Guid.Parse(request.Predecessor.DestinationId) &&
            corrected.Correction.PredecessorEventId == Guid.Parse(request.Predecessor.EventId) &&
            corrected.Correction.PredecessorRevision == 1 &&
            corrected.Correction.PredecessorRepresentationSha256 == request.Predecessor.RepresentationSha256 &&
            corrected.Correction.PredecessorHandoffId == Guid.Parse(request.Predecessor.HandoffId) &&
            corrected.Correction.PredecessorApplicationReceiptId == Guid.Parse(request.Predecessor.ApplicationReceiptId) &&
            corrected.Correction.PredecessorCloudAcceptanceId == Guid.Parse(request.Predecessor.CloudAcceptanceId) &&
            corrected.Correction.PredecessorApplicationEvidenceSha256 == request.Predecessor.ApplicationEvidenceSha256,
            "revision 1 bytes preserved and revision 2 has exact predecessor lineage");
        Check(await scalar("""
            SELECT count(*)=1 AND min(cursor)=@expected_cursor
            FROM dc.capture_result_event
            WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination
                AND result_id=@result AND revision=2
            """, [..parameters, ("destination", Guid.Parse(request.Predecessor.DestinationId)),
                ("result", Guid.Parse(request.Predecessor.ResultId)), ("expected_cursor", beforeCursor + 1)]) is true &&
            await scalar("""
                SELECT count(*)=1 AND min(reason_code)='CAPTURE_CORRECTION_APPROVED'
                FROM dc.capture_technical_outcome WHERE tenant_id=@tenant AND facility_id=@facility AND raw_id=@raw
                    AND disposition='ELIGIBLE' AND reason_code='CAPTURE_CORRECTION_APPROVED'
                """, parameters) is true &&
            await scalar("""
                SELECT count(*)=1 FROM dc.capture_correction_publication
                WHERE tenant_id=@tenant AND facility_id=@facility AND assertion_id=@assertion
                """, [..parameters, ("assertion", assertionId)]) is true,
            "single terminal technical outcome, publication and next event cursor");
        await sql("""
            UPDATE dc.capture_technical_policy SET revoked_at=clock_timestamp()
            WHERE tenant_id=@tenant AND facility_id=@facility AND policy_id=@manual_policy AND revoked_at IS NULL
            """, parameters);
    }

    private static void Check(bool passed, string assertion)
    {
        if (!passed)
            throw new InvalidOperationException("Correction intake: " + assertion);
    }
}
