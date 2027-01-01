using DeviceConnect.Contracts;

namespace DeviceConnect.Rollout;

public sealed partial class RolloutCoordinator
{
    public RolloutResultCode RegisterBaseline(RolloutScope scope, ExactPluginLock exactLock, ReadOnlyMemory<byte> operatorCredential,
        ReadOnlyMemory<byte> hostProof)
    {
        var now = clock.GetUtcNow();
        if (!Authorized(operatorCredential, scope, RolloutRight.RegisterBaseline, now, out _))
            return RolloutResultCode.Forbidden;
        if (exactLock is not { Valid: true } || hostProof.Length is < 1 or > MaxProofBytes)
            return RolloutResultCode.InvalidRequest;

        var original = hostProof.ToArray();
        var observed = authority.VerifyHostObservation(scope, original, now);
        var trust = CurrentTrust(scope, exactLock, now);
        if (trust is null)
            return RolloutResultCode.TrustRefused;
        if (!Authentic(observed, scope, now) || observed is not { Fact: RolloutFact.BaselineObserved, ExpectedRevision: 0 } ||
            observed.OperationId != Guid.Empty || observed.ActionId != Guid.Empty || observed.Generation <= 0 ||
            observed.SessionId == Guid.Empty || observed.LockSha256 != trust.ExactLockSha256 || observed.TrustEpoch != trust.Epoch)
            return RolloutResultCode.HostEvidenceRefused;

        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        using var prior = Command(db, tx, """
            SELECT historical_baseline FROM rollout_lane WHERE tenant=$tenant AND facility=$facility AND device=$device AND host=$host
            """, Scope(scope));
        if (prior.ExecuteScalar() is byte[] baseline)
        {
            if (!baseline.AsSpan().SequenceEqual(original) || !AdvanceTime(db, tx, scope, now))
                return RolloutResultCode.Conflict;
            tx.Commit();
            return RolloutResultCode.ExactReplay;
        }
        if (observed.ObservedAtUtc < now.AddMinutes(-5))
            return RolloutResultCode.HostEvidenceRefused;

        var lane = new RolloutLane(scope, observed.Generation, observed.Generation, exactLock, observed.SessionId,
            RolloutAdmission.Active, null);
        using var insert = Command(db, tx, """
            INSERT INTO rollout_lane (tenant,facility,device,host,snapshot,historical_baseline,trusted_wall)
            VALUES ($tenant,$facility,$device,$host,$snapshot,$proof,$now) ON CONFLICT DO NOTHING
            """, Scope(scope, ("snapshot", Encode(lane)), ("proof", original), ("now", WireJson.Utc(now))));
        if (insert.ExecuteNonQuery() != 1)
            return RolloutResultCode.Conflict;
        tx.Commit();
        return RolloutResultCode.Recorded;
    }

    public RolloutResult Plan(RolloutScope scope, RolloutPlan plan, ReadOnlyMemory<byte> credential)
    {
        var now = clock.GetUtcNow();
        if (!Authorized(credential, scope, RolloutRight.Plan, now, out var actor))
            return new(RolloutResultCode.Forbidden);
        if (plan is not { OperationId: var id, DesiredLock.Valid: true, ExpectedFenceGeneration: > 0,
                Ring: RolloutRing.Canary or RolloutRing.Stable } ||
            id == Guid.Empty || plan.CampaignId == Guid.Empty || plan.RollbackOf == Guid.Empty)
            return new(RolloutResultCode.InvalidRequest);

        var digest = WireJson.Sha256(Encode(plan));
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        var lane = LoadLane(db, tx, scope);
        if (lane is null)
            return new(RolloutResultCode.ScopeUnavailable);
        if (!AdvanceTime(db, tx, scope, now))
            return new(RolloutResultCode.TrustRefused);
        if (Replay(db, tx, scope, id, id, actor, digest) is { } recorded)
            return recorded;
        if (lane.ActiveOperationId is not null || lane.FenceGeneration != plan.ExpectedFenceGeneration || lane.FenceGeneration == long.MaxValue)
            return new(RolloutResultCode.Conflict);

        var desired = plan.DesiredLock;
        var rollback = plan.RollbackOf is { } target ? LoadOperation(db, tx, scope, target).Operation : null;
        var downgrade = desired.PackageId == lane.ObservedLock.PackageId &&
            Version.Parse(desired.PackageVersion) < Version.Parse(lane.ObservedLock.PackageVersion);
        if (plan.RollbackOf is not null)
        {
            if (lane.Admission != RolloutAdmission.Quarantined ||
                rollback is not { Phase: RolloutPhase.Quarantined } || lane.LastQuarantineOperationId != plan.RollbackOf ||
                desired != rollback.PreviousLock)
                return new(RolloutResultCode.InvalidPhase);
        }
        else if (lane.Admission != RolloutAdmission.Active || downgrade || desired == lane.ObservedLock)
        {
            return new(RolloutResultCode.InvalidPhase);
        }

        var trust = CurrentTrust(scope, desired, now);
        if (trust is null)
            return new(RolloutResultCode.TrustRefused);
        var policy = authority.ReadPolicy(scope, plan.CampaignId, now);
        if (policy?.Valid(plan.CampaignId, trust.ExactLockSha256, now) != true || !RecordPolicy(db, tx, scope, policy))
            return new(RolloutResultCode.CampaignBlocked);

        var counts = Progress(db, tx, scope, policy.CampaignId, now);
        if (counts.Failed > policy.FailureBudget || (plan.Ring == RolloutRing.Canary && counts.Enrolled >= policy.MaximumCanaries))
            return new(RolloutResultCode.CampaignBlocked);

        var operation = new RolloutOperation(scope, plan, 1, lane.FenceGeneration + 1, RolloutPhase.StagePending, lane.ObservedLock,
            lane.ObservedGeneration, lane.ObservedSessionId, Guid.Empty, null, null, null, null);
        operation = operation with { Action = Action(operation, RolloutActionKind.Stage, desired, operation.Generation, trust, now) };

        using var create = Command(db, tx, """
            INSERT INTO rollout_operation (tenant,facility,device,host,operation,campaign,ring,phase,snapshot,plan_digest)
            VALUES ($tenant,$facility,$device,$host,$operation,$campaign,$ring,$phase,$snapshot,$digest)
            ON CONFLICT DO NOTHING
            """, Scope(scope, ("operation", id.ToString("D")), ("campaign", plan.CampaignId.ToString("D")),
                ("ring", plan.Ring), ("phase", operation.Phase), ("snapshot", Encode(operation)), ("digest", digest)));
        if (create.ExecuteNonQuery() != 1)
            return new(RolloutResultCode.Conflict);
        UpdateLane(db, tx, lane with { FenceGeneration = operation.Generation, ActiveOperationId = id });
        RecordDecision(db, tx, operation, id, actor, digest, null);
        tx.Commit();
        return new(RolloutResultCode.Recorded, operation);
    }

    public RolloutOperation? Read(RolloutScope scope, Guid operationId, ReadOnlyMemory<byte> credential)
    {
        if (!Authorized(credential, scope, RolloutRight.Read, clock.GetUtcNow(), out _))
            return null;
        using var db = Open();
        return LoadOperation(db, null, scope, operationId).Operation;
    }

    public RolloutLane? ReadLane(RolloutScope scope, ReadOnlyMemory<byte> credential)
    {
        if (!Authorized(credential, scope, RolloutRight.Read, clock.GetUtcNow(), out _))
            return null;
        using var db = Open();
        return LoadLane(db, null, scope);
    }

    public RolloutHostAction? ReadHostAction(RolloutScope scope, Guid operationId, ReadOnlyMemory<byte> hostCredential)
    {
        var now = clock.GetUtcNow();
        if (!Authorized(hostCredential, scope, RolloutRight.Observe, now, out _))
            return null;
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        if (!AdvanceTime(db, tx, scope, now))
            return null;
        var operation = LoadOperation(db, tx, scope, operationId).Operation;
        if (operation?.Action is not { } action || action.ExpiresAtUtc <= now)
            return null;
        if (action.Kind is RolloutActionKind.Stage or RolloutActionKind.Apply or RolloutActionKind.VerifyHealth)
        {
            if (CurrentTrust(scope, action.ExactLock, now) is not { } trust ||
                trust.Epoch != action.TrustEpoch || trust.VerificationSha256 != action.TrustEvidenceSha256)
                return null;
            if (action.Kind is RolloutActionKind.Apply && !PolicyStillApproved(db, scope, operation, now, tx))
                return null;
        }
        tx.Commit();
        return action;
    }

    public bool PermitExistingSession(RolloutScope scope, long observedGeneration, Guid sessionId, string exactLockSha256,
        ReadOnlyMemory<byte> hostCredential)
    {
        var now = clock.GetUtcNow();
        if (!Authorized(hostCredential, scope, RolloutRight.CheckAcquisition, now, out _) || sessionId == Guid.Empty)
            return false;
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        var lane = LoadLane(db, tx, scope);
        if (lane is not { Admission: RolloutAdmission.Active } || lane.ObservedGeneration != observedGeneration ||
            lane.ObservedSessionId != sessionId || lane.ObservedLock.ComputeSha256() != exactLockSha256 ||
            CurrentTrust(scope, lane.ObservedLock, now) is null || !AdvanceTime(db, tx, scope, now))
            return false;
        tx.Commit();
        return true;
    }

    private RolloutTrust? CurrentTrust(RolloutScope scope, ExactPluginLock exactLock, DateTimeOffset now)
    {
        var evidence = authority.ReadTrust(scope, exactLock, now);
        return evidence?.Valid(exactLock.ComputeSha256(), now) == true ? evidence : null;
    }

    private bool Authorized(ReadOnlyMemory<byte> credential, RolloutScope scope, RolloutRight right, DateTimeOffset now,
        out Guid actor)
    {
        actor = default;
        if (scope is not { Valid: true } || credential.Length is < 1 or > MaxProofBytes)
            return false;
        actor = authority.Authorize(credential, scope, right, now) ?? Guid.Empty;
        return actor != Guid.Empty;
    }

    private static bool Authentic(RolloutHostObservation? evidence, RolloutScope scope, DateTimeOffset now) =>
        evidence is not null && evidence.Scope == scope && evidence.EvidenceId != Guid.Empty &&
        WireJson.IsDigest(evidence.ObservationSha256) && WireJson.IsDigest(evidence.LockSha256) &&
        evidence.ObservedAtUtc.Offset == TimeSpan.Zero && evidence.ObservedAtUtc <= now;

    private static RolloutHostAction Action(RolloutOperation operation, RolloutActionKind kind, ExactPluginLock exact,
        long generation, RolloutTrust? trust, DateTimeOffset now)
    {
        var expires = now.AddMinutes(2);
        if (trust is not null && trust.ExpiresAtUtc < expires)
            expires = trust.ExpiresAtUtc;
        return new(Guid.NewGuid(), operation.Plan.OperationId, operation.Scope, operation.Revision, kind,
            exact, exact.ComputeSha256(), generation, operation.PreviousSessionId,
            kind == RolloutActionKind.VerifyHealth ? operation.AppliedSessionId :
                kind == RolloutActionKind.DrainOwner ? operation.PreviousSessionId : Guid.Empty,
            trust?.Epoch ?? 0,
            trust?.VerificationSha256, operation.LastObservationSha256, now, expires);
    }
}
