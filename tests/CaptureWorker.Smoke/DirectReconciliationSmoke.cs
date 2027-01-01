using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Cloud.CaptureWorker;
using DeviceConnect.Contracts;

internal static class DirectReconciliationSmoke
{
    internal static async Task VerifyAsync(ReviewStore store, CapturePolicySmoke policy, CaptureWorkerScope facility,
        Guid raw, Func<string, (string Name, object Value)[], Task> sql,
        Func<string, (string Name, object Value)[], Task<object?>> scalar, CancellationToken ct)
    {
        const string issuer = "https://id.test.invalid/realms/direct-smoke";
        var destination = Guid.NewGuid();
        var route = Guid.NewGuid();
        var foreignTenant = Guid.NewGuid();
        var foreignFacility = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        using var signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Synthetic direct receipt test", signingKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        using var certificate = request.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1));

        (string Name, object Value)[] scope = [
            ("tenant", facility.TenantId), ("facility", facility.FacilityId), ("destination", destination), ("route", route)
        ];
        await sql("""
            UPDATE dc.destination SET enabled=false WHERE tenant_id=@tenant AND facility_id=@facility;
            INSERT INTO dc.destination(tenant_id,facility_id,destination_id,enabled,idempotent,approved_origin,key_id,capture_transport)
                VALUES (@tenant,@facility,@destination,true,true,'https://receiver.example.invalid/','fixture-direct','DIRECT');
            INSERT INTO dc.capture_direct_route(tenant_id,facility_id,route_id,destination_id,
                application_signer_certificate,application_signer_sha256,enabled)
                VALUES (@tenant,@facility,@route,@destination,@certificate,@certificate_sha,true);
            INSERT INTO dc.facility(tenant_id,facility_id) VALUES(@foreign_tenant,@foreign_facility);
            INSERT INTO dc.control_principal(tenant_id,facility_id,actor_id,issuer,subject,actor_kind,allowed_scopes,destination_id)
                VALUES (@tenant,@facility,@operator,@issuer,'operator','HUMAN',ARRAY['delivery:reconcile','delivery:read'],NULL),
                    (@foreign_tenant,@foreign_facility,@foreign_operator,@issuer,'foreign','HUMAN',ARRAY['delivery:reconcile'],NULL),
                    (@tenant,@facility,@receiver,@issuer,'receiver','DESTINATION_CLIENT',ARRAY['receipts:write'],@destination)
            """, [.. scope, ("certificate", certificate.RawData), ("certificate_sha", WireJson.Sha256(certificate.RawData)),
            ("issuer", issuer), ("foreign_tenant", foreignTenant), ("foreign_facility", foreignFacility),
            ("operator", Guid.NewGuid()), ("foreign_operator", Guid.NewGuid()), ("receiver", Guid.NewGuid())]);
        await policy.ApprovePolicyAsync("MANUAL", destination);
        var review = await policy.EvaluateAsync(raw, "direct-reconciliation-review");
        CapturePolicySmoke.ExpectOutcome(review, 201, "REVIEW_REQUIRED", "TECHNICAL_REVIEW_REQUIRED");
        var evaluation = review.Payload!.Value.GetProperty("outcome").GetProperty("evaluationId").GetString()!;
        Environment.SetEnvironmentVariable("DC_CAPTURE_DIRECT_ENABLED", null);
        try
        {
            await policy.DecideAsync(raw, evaluation, true, "direct-reconciliation-approve");
            throw new InvalidOperationException("A direct capture published while its transport profile was disabled.");
        }
        catch (CaptureDirectRouteUnavailableException)
        {
            // Reusing the evaluation and idempotency key below proves the failed transaction did not consume either.
        }
        finally
        {
            Environment.SetEnvironmentVariable("DC_CAPTURE_DIRECT_ENABLED", "1");
        }
        CapturePolicySmoke.ExpectOutcome(await policy.DecideAsync(raw, evaluation, true, "direct-reconciliation-approve"),
            201, "ELIGIBLE", "TECHNICALLY_APPROVED");

        var publicationJson = (string?)await scalar("""
            SELECT json_build_object('eventId',q.event_id,'resultId',e.result_id,'digest',r.representation_sha256)::text
            FROM dc.capture_direct_delivery q
            JOIN dc.capture_result_event e USING(tenant_id,facility_id,destination_id,event_id)
            JOIN dc.capture_result_revision r USING(tenant_id,facility_id,destination_id,result_id,revision)
            WHERE q.tenant_id=@tenant AND q.facility_id=@facility AND q.route_id=@route
            """, scope) ?? throw new InvalidOperationException("The approved capture did not publish a direct delivery.");
        using var publication = JsonDocument.Parse(publicationJson);
        var eventId = publication.RootElement.GetProperty("eventId").GetGuid();
        var resultId = publication.RootElement.GetProperty("resultId").GetGuid();
        var digest = publication.RootElement.GetProperty("digest").GetString()!;
        var attempt = Guid.NewGuid();
        await sql("""
            INSERT INTO dc.capture_direct_attempt(tenant_id,facility_id,destination_id,event_id,attempt_id,attempt_number,key_id)
                VALUES(@tenant,@facility,@destination,@event,@attempt,1,'fixture-direct');
            INSERT INTO dc.capture_direct_attempt_outcome(tenant_id,facility_id,destination_id,event_id,attempt_id,code)
                VALUES(@tenant,@facility,@destination,@event,@attempt,'HTTP_NO_RESPONSE');
            UPDATE dc.capture_direct_delivery SET state='UNCERTAIN',attempt_count=1,
                ambiguous_attempt=true,last_error='HTTP_NO_RESPONSE'
            WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination AND event_id=@event;
            """, [.. scope, ("event", eventId), ("attempt", attempt)]);

        var op = new TokenActor(issuer, "operator", ["delivery:reconcile", "delivery:read"], facility.FacilityId);
        var foreign = new TokenActor(issuer, "foreign", ["delivery:reconcile"], foreignFacility);
        var receiver = new TokenActor(issuer, "receiver", ["receipts:write"], facility.FacilityId);
        var uncertain = new DirectReconciliationRequest("2.0", Guid.NewGuid(), "UNCERTAIN_REVIEWED", "UNCERTAIN",
            digest, new string('a', 64));

        Task<Reply> Record(TokenActor caller, DirectReconciliationRequest body, string key) =>
            store.ScopedAsync(caller, "delivery:reconcile", "HUMAN",
                (tx, p) => ReviewStore.RecordDirectReconciliationAsync(tx, p, route, eventId, body, key, ct), ct);
        Task<Reply> Read(TokenActor caller, Guid caseId) => store.ScopedAsync(caller, "delivery:reconcile", "HUMAN",
            (tx, p) => ReviewStore.ReadDirectReconciliationAsync(tx, p, route, eventId, caseId, ct), ct);
        Task<Reply> ReadDelivery() => store.ScopedAsync(op, "delivery:read", "HUMAN",
            (tx, p) => ReviewStore.DirectCaptureDeliveryAsync(tx, p, route, eventId, ct), ct);

        Require((await Record(op with { Scopes = ["delivery:read"] }, uncertain, "denied")).Status == 403,
            "A read-only operator could record a case.");
        Require((await Record(foreign, uncertain, "foreign-write")).Status == 404,
            "Another facility could record a case.");
        Require((await Record(op, uncertain with { ExpectedRepresentationSha256 = new string('b', 64) }, "wrong-digest")).Code ==
            "DIRECT_RECONCILIATION_EVIDENCE_CHANGED", "The operator could attest to the wrong immutable result.");
        var copies = await Task.WhenAll(Record(op, uncertain, "exact-uncertain"), Record(op, uncertain, "exact-uncertain"));
        Require(copies.Select(item => item.Status).Order().SequenceEqual(new[] { 200, 201 }),
            "Concurrent exact replay did not return one created case and one replay.");
        var original = await Read(op, uncertain.CaseId);
        Require(original.Status == 200 && original.Payload!.Value.GetProperty("siteEvidenceSha256").GetString() ==
            uncertain.SiteEvidenceSha256, "The case evidence did not read back exactly.");
        Require((await Read(foreign, uncertain.CaseId)).Status == 404, "Another facility could read the case.");
        Require((await Record(op, uncertain with { SiteEvidenceSha256 = new string('c', 64) }, "exact-uncertain")).Code ==
            "IDEMPOTENCY_CONFLICT", "A replay overwrote the original audit case.");
        var held = (await ReadDelivery()).Payload!.Value.GetProperty("delivery");
        Require(held.GetProperty("state").GetString() == "UNCERTAIN" && held.GetProperty("attemptCount").GetInt32() == 1,
            "Review changed the uncertain delivery state or requested a retry.");

        var applicationReceipt = Guid.NewGuid();
        var receipt = new DirectCaptureReceiptV2("2.0", DirectCaptureReceiptV2.ApplicationConfirmed, facility.TenantId,
            facility.FacilityId, route, destination, eventId, resultId, 1, digest, attempt, applicationReceipt, Guid.NewGuid(),
            WireJson.Utc(DateTimeOffset.UtcNow));
        var signed = DirectCaptureReceiptProof.Sign(receipt, certificate);
        var confirmed = await store.ScopedAsync(receiver, "receipts:write", "DESTINATION_CLIENT",
            (tx, p) => ReviewStore.RecordDirectCaptureReceiptAsync(tx, p, eventId, signed, ct), ct);
        Require(confirmed.Status == 201, "The original signed attempt did not settle after uncertainty.");
        Require((await Record(op, uncertain with { CaseId = Guid.NewGuid() }, "stale-uncertain")).Code ==
            "DIRECT_RECONCILIATION_EVIDENCE_CHANGED", "An outdated uncertain observation could be recorded after confirmation.");

        var corrected = uncertain with { CaseId = Guid.NewGuid(), Action = "HIS_CORRECTION_RECORDED",
            ExpectedState = "APPLICATION_CONFIRMED", ExpectedApplicationReceiptId = applicationReceipt };
        Require((await Record(op, corrected with { ExpectedApplicationReceiptId = Guid.NewGuid() }, "wrong-receipt")).Code ==
            "DIRECT_RECONCILIATION_EVIDENCE_CHANGED", "A correction case accepted a different receipt.");
        Require((await Record(op, corrected, "exact-correction")).Status == 201, "The correction case failed.");
        Require((await Record(op, corrected, "duplicate-case")).Code == "DIRECT_RECONCILIATION_CASE_CONFLICT",
            "An existing case was recreated under a different idempotency key.");
        var final = (await ReadDelivery()).Payload!.Value.GetProperty("delivery");
        Require(final.GetProperty("state").GetString() == "APPLICATION_CONFIRMED" &&
            final.GetProperty("applicationReceipt").GetProperty("applicationReceiptId").GetGuid() == applicationReceipt &&
            final.GetProperty("attemptCount").GetInt32() == 1, "The correction audit changed the original delivery.");
        var audits = await scalar("""
            SELECT count(*) FROM dc.audit WHERE tenant_id=@tenant AND facility_id=@facility
                AND code='DIRECT_HIS_RECONCILIATION_RECORDED' AND resource_id IN (@uncertain,@correction)
            """, [.. scope, ("uncertain", uncertain.CaseId), ("correction", corrected.CaseId)]);
        Require(audits is 2L, "The two durable cases did not produce exactly two audit records.");
        Console.WriteLine("PASS direct reconciliation kept exact scoped evidence and monotonic delivery state across replay and late receipt.");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }
}
