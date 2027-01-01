using System.Text.Json;
using DeviceConnect.Cloud.CaptureWorker;
using DeviceConnect.Contracts;

internal sealed class CapturePolicySmoke(ReviewStore store, CaptureWorkerScope scope, Guid actor, Guid device,
    string profile, string contextIssuer, Func<string, (string Name, object Value)[], Task> sql, CancellationToken ct)
{
    private const string TokenIssuer = "https://id.test.invalid/realms/capture";
    private const string Subject = "synthetic-reviewer";
    private const string OtherOperator = "synthetic-other-operator";
    private const string Consumer = "synthetic-capture-consumer";
    private readonly Guid _destination = Guid.NewGuid();
    private readonly Guid _foreignDestination = Guid.NewGuid();
    private readonly CaptureWorkerScope _foreign = new(Guid.NewGuid(), Guid.NewGuid());
    private TokenActor Human => new(TokenIssuer, Subject, ["technical:review", "technical:approve", "capture:request"], scope.FacilityId);
    private (string Name, object Value)[] Scope(params (string Name, object Value)[] values) =>
        [("tenant", scope.TenantId), ("facility", scope.FacilityId), .. values];

    public Task InitializeAsync() => sql("""
        INSERT INTO dc.facility (tenant_id,facility_id) VALUES (@foreign_tenant,@foreign_facility);
        INSERT INTO dc.destination (tenant_id,facility_id,destination_id,enabled,idempotent,approved_origin,key_id)
        VALUES (@tenant,@facility,@destination,true,true,'https://example.invalid/','synthetic-reference'),
            (@foreign_tenant,@foreign_facility,@foreign_destination,true,true,'https://example.invalid/','synthetic-reference');
        INSERT INTO dc.control_principal (tenant_id,facility_id,actor_id,issuer,subject,actor_kind,allowed_scopes)
        VALUES (@tenant,@facility,@actor,@issuer,@subject,'HUMAN',ARRAY['technical:review','technical:approve','capture:request']),
            (@tenant,@facility,@other_actor,@issuer,@other_operator,'HUMAN',ARRAY['capture:request']),
            (@foreign_tenant,@foreign_facility,@foreign_actor,@issuer,@subject,'HUMAN',ARRAY['technical:review','technical:approve','capture:request']);
        INSERT INTO dc.control_principal (tenant_id,facility_id,actor_id,issuer,subject,actor_kind,allowed_scopes,destination_id)
        VALUES (@tenant,@facility,@consumer_actor,@issuer,@consumer_subject,'DESTINATION_CLIENT',ARRAY['results:read'],@destination),
            (@foreign_tenant,@foreign_facility,@foreign_consumer,@issuer,@consumer_subject,'DESTINATION_CLIENT',
             ARRAY['results:read'],@foreign_destination);
        """, Scope(("foreign_tenant", _foreign.TenantId), ("foreign_facility", _foreign.FacilityId),
            ("foreign_actor", Guid.NewGuid()), ("destination", _destination), ("actor", actor), ("issuer", TokenIssuer),
            ("subject", Subject), ("other_actor", Guid.NewGuid()), ("other_operator", OtherOperator),
            ("foreign_destination", _foreignDestination), ("consumer_actor", Guid.NewGuid()),
            ("foreign_consumer", Guid.NewGuid()), ("consumer_subject", Consumer)));

    public Task ApprovePolicyAsync(string mode, Guid? destination = null) => sql("""
        INSERT INTO dc.capture_technical_policy
            (tenant_id,facility_id,policy_id,version,device_id,profile_lock,mapping_version,context_issuer,
                destination_id,mode,effective_from,expires_at,approved_by)
        VALUES (@tenant,@facility,@policy,1,@device,@profile,'2.0.0',@issuer,@destination,@mode,
            clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes',@actor)
        """, Scope(("policy", Guid.NewGuid()), ("device", device), ("profile", profile), ("issuer", contextIssuer),
            ("destination", destination ?? _destination), ("mode", mode), ("actor", actor)));

    public Task RevokePoliciesAsync() => sql("""
        UPDATE dc.capture_technical_policy SET revoked_at=clock_timestamp()
        WHERE tenant_id=@tenant AND facility_id=@facility AND revoked_at IS NULL
        """, Scope());

    public Task<Reply> EvaluateAsync(Guid raw, string key) =>
        store.ScopedAsync(Human, "technical:review", "HUMAN",
            (tx, p) => ReviewStore.EvaluateCaptureAsync(tx, p, raw, key, null, ct), ct);

    public Task<Reply> DecideAsync(Guid raw, string evaluation, bool approve, string key) =>
        store.ScopedAsync(Human, "technical:approve", "HUMAN",
            (tx, p) => ReviewStore.EvaluateCaptureAsync(tx, p, raw, key,
                new(evaluation, approve, "SYNTHETIC_CONFIRMATION"), ct), ct);

    public Task<Reply> ReadOperatorResultAsync(Guid commandId) => ReadOperatorResultAsync(Human, commandId);

    public async Task AssertOperatorResultScopeAsync(Guid commandId)
    {
        if ((await ReadOperatorResultAsync(Human with { Subject = OtherOperator }, commandId)).Status != 404 ||
            (await ReadOperatorResultAsync(Human with { Facility = _foreign.FacilityId }, commandId)).Status != 404 ||
            (await ReadOperatorResultAsync(Human with { Scopes = ["technical:review"] }, commandId)).Status != 403)
            throw new InvalidOperationException("Command result leaked across originator, facility or scope.");
    }

    private Task<Reply> ReadOperatorResultAsync(TokenActor caller, Guid commandId) =>
        store.ScopedAsync(caller, "capture:request", "HUMAN",
            (tx, principal) => ReviewStore.ReadCaptureOperatorResultAsync(tx, principal, commandId, ct), ct);

    public async Task AssertCrossScopeDeniedAsync(Guid raw)
    {
        var foreign = Human with { Facility = _foreign.FacilityId };
        var detail = await store.ScopedAsync(foreign, "technical:review", "HUMAN",
            (tx, p) => ReviewStore.CapturePolicyDetailAsync(tx, p, raw, ct), ct);
        var evaluate = await store.ScopedAsync(foreign, "technical:review", "HUMAN",
            (tx, p) => ReviewStore.EvaluateCaptureAsync(tx, p, raw, "outside-scope", null, ct), ct);
        var scopeDenied = await store.ScopedAsync(Human with { Scopes = ["technical:review"] }, "technical:approve", "HUMAN",
            (tx, p) => ReviewStore.EvaluateCaptureAsync(tx, p, raw, "outside-scope", null, ct), ct);
        if (detail.Status != 404 || evaluate.Status != 404 || scopeDenied.Status != 403)
            throw new InvalidOperationException("V2 scoped technical review exposed an unauthorized resource.");
    }

    public async Task AssertCanonicalFeedAsync(Guid firstRaw, bool includesCorrection)
    {
        var consumer = new TokenActor(TokenIssuer, Consumer, ["results:read"], scope.FacilityId);
        Task<Reply> Feed(TokenActor identity, long after, int limit) => store.ScopedAsync(identity, "results:read",
            "DESTINATION_CLIENT", (tx, p) => ReviewStore.ReadCaptureFeedAsync(tx, p, after, limit, ct), ct);
        Task<Reply> Result(TokenActor identity, Guid id, int version) => store.ScopedAsync(identity, "results:read",
            "DESTINATION_CLIENT", (tx, p) => ReviewStore.ReadCanonicalCaptureAsync(tx, p, id, version, ct), ct);

        var firstPage = await Feed(consumer, 0, 1);
        var head = firstPage.Payload?.Deserialize<CanonicalCaptureFeedV2>(WireJson.Options);
        if (firstPage.Status != 200 || head is not { Items: [var first], HasMore: true, NextCursor: "1" } ||
            first.DestinationId != _destination || first.Cursor != "1")
            throw new InvalidOperationException("First canonical event cursor or route is incorrect.");

        var tailPage = await Feed(consumer, 1, 10);
        var tail = tailPage.Payload?.Deserialize<CanonicalCaptureFeedV2>(WireJson.Options);
        var expectedCursors = includesCorrection ? new[] { "2", "3", "4" } : new[] { "2", "3" };
        if (tailPage.Status != 200 || tail is not { HasMore: false } ||
            tail.NextCursor != expectedCursors[^1] || !tail.Items.Select(eventItem => eventItem.Cursor).SequenceEqual(expectedCursors))
            throw new InvalidOperationException("Canonical cursor skipped or duplicated an eligible event.");

        var reply = await Result(consumer, first.ResultId, first.Revision);
        var bytes = reply.ExactBody ?? throw new InvalidOperationException("Canonical bytes were not returned.");
        var canonical = JsonSerializer.Deserialize<CanonicalCaptureV2>(bytes, WireJson.Options);
        if (reply.Status != 200 || WireJson.Sha256(bytes) != first.RepresentationSha256 ||
            canonical is not { Revision: 1, Source.Status: "FINAL", Decision.Disposition: "TECHNICALLY_ELIGIBLE" } ||
            canonical.Source.RawId != firstRaw || canonical.Panel.Observations[1].ValueOriginal != "16.00" ||
            canonical.Panel.Observations[1].DecimalScale != 2 || canonical.Panel.Observations[1].UnitOriginal is not null)
            throw new InvalidOperationException("Canonical result lost original values, provenance, or exact revision.");

        var correctedReply = await Result(consumer, first.ResultId, 2);
        if (includesCorrection)
        {
            var correctedEvent = tail.Items[0];
            if (correctedReply.Status != 200 || correctedReply.ExactBody is not { } correctedBytes ||
                correctedEvent.EventType != CanonicalCaptureEventV2.CorrectedEventType ||
                correctedEvent.ReadDeliverableRepresentation(correctedBytes) is not { Correction: { } lineage } ||
                correctedEvent.ResultId != first.ResultId || lineage.PredecessorEventId != first.EventId ||
                lineage.PredecessorRepresentationSha256 != first.RepresentationSha256)
                throw new InvalidOperationException("The corrected feed event did not resolve to the exact linked revision.");
        }
        else if (correctedReply.Status != 404)
            throw new InvalidOperationException("An unpublished correction was visible to the destination.");

        var foreign = consumer with { Facility = _foreign.FacilityId };
        var foreignFeed = await Feed(foreign, 0, 10);
        if (foreignFeed.Payload?.Deserialize<CanonicalCaptureFeedV2>(WireJson.Options)?.Items.Length != 0 ||
            (await Result(foreign, first.ResultId, 1)).Status != 404 ||
            (await Feed(consumer with { Scopes = [] }, 0, 10)).Status != 403)
            throw new InvalidOperationException("Canonical result or feed escaped the destination grant.");
    }

    public static void ExpectOutcome(Reply reply, int status, string disposition, string reason)
    {
        if (reply.Status != status || reply.Payload is not { } payload)
            throw new InvalidOperationException($"Expected capture policy HTTP {status}, got {reply.Status} {reply.Code}.");
        var outcome = payload.GetProperty("outcome");
        if (outcome.GetProperty("disposition").GetString() != disposition || outcome.GetProperty("reasonCode").GetString() != reason)
            throw new InvalidOperationException($"Expected capture policy {disposition}/{reason}, got {outcome.GetRawText()}.");
    }
}
