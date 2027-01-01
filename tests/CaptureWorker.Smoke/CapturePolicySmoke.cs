using DeviceConnect.Cloud.CaptureWorker;

internal sealed class CapturePolicySmoke(ReviewStore store, CaptureWorkerScope scope, Guid actor, Guid device,
    string profile, string contextIssuer, Func<string, (string Name, object Value)[], Task> sql, CancellationToken ct)
{
    private const string TokenIssuer = "https://id.test.invalid/realms/capture";
    private const string Subject = "synthetic-reviewer";
    private readonly Guid _destination = Guid.NewGuid();
    private readonly CaptureWorkerScope _foreign = new(Guid.NewGuid(), Guid.NewGuid());
    private TokenActor Human => new(TokenIssuer, Subject, ["technical:review", "technical:approve"], scope.FacilityId);
    private (string Name, object Value)[] Scope(params (string Name, object Value)[] values) =>
        [("tenant", scope.TenantId), ("facility", scope.FacilityId), .. values];

    public Task InitializeAsync() => sql("""
        INSERT INTO dc.facility (tenant_id,facility_id) VALUES (@foreign_tenant,@foreign_facility);
        INSERT INTO dc.destination (tenant_id,facility_id,destination_id,enabled,idempotent,approved_origin,key_id)
        VALUES (@tenant,@facility,@destination,true,true,'https://example.invalid/','synthetic-reference');
        INSERT INTO dc.control_principal (tenant_id,facility_id,actor_id,issuer,subject,actor_kind,allowed_scopes)
        VALUES (@tenant,@facility,@actor,@issuer,@subject,'HUMAN',ARRAY['technical:review','technical:approve']),
            (@foreign_tenant,@foreign_facility,@foreign_actor,@issuer,@subject,'HUMAN',ARRAY['technical:review','technical:approve']);
        """, Scope(("foreign_tenant", _foreign.TenantId), ("foreign_facility", _foreign.FacilityId),
            ("foreign_actor", Guid.NewGuid()), ("destination", _destination), ("actor", actor), ("issuer", TokenIssuer),
            ("subject", Subject)));

    public Task ApprovePolicyAsync(string mode) => sql("""
        INSERT INTO dc.capture_technical_policy
            (tenant_id,facility_id,policy_id,version,device_id,profile_lock,mapping_version,context_issuer,
                destination_id,mode,effective_from,expires_at,approved_by)
        VALUES (@tenant,@facility,@policy,1,@device,@profile,'2.0.0',@issuer,@destination,@mode,
            clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes',@actor)
        """, Scope(("policy", Guid.NewGuid()), ("device", device), ("profile", profile), ("issuer", contextIssuer),
            ("destination", _destination), ("mode", mode), ("actor", actor)));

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

    public static void ExpectOutcome(Reply reply, int status, string disposition, string reason)
    {
        if (reply.Status != status || reply.Payload is not { } payload)
            throw new InvalidOperationException($"Expected capture policy HTTP {status}, got {reply.Status} {reply.Code}.");
        var outcome = payload.GetProperty("outcome");
        if (outcome.GetProperty("disposition").GetString() != disposition || outcome.GetProperty("reasonCode").GetString() != reason)
            throw new InvalidOperationException($"Expected capture policy {disposition}/{reason}, got {outcome.GetRawText()}.");
    }
}
