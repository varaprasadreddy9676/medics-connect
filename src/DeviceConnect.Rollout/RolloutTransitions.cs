using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Rollout;

public sealed partial class RolloutCoordinator
{
    public RolloutResult Decide(RolloutScope scope, Guid operationId, RolloutMutation request, ReadOnlyMemory<byte> credential)
    {
        if (request is null || operationId == Guid.Empty || request.EventId == Guid.Empty || request.ExpectedRevision <= 0)
            return new(RolloutResultCode.InvalidRequest);
        var right = request.Decision switch
        {
            RolloutDecision.RequestDrain => RolloutRight.Drain,
            RolloutDecision.PermitActivation or RolloutDecision.RefreshHealth => RolloutRight.Activate,
            RolloutDecision.Cancel or RolloutDecision.Quarantine or RolloutDecision.Reconcile => RolloutRight.Stop,
            _ => (RolloutRight?)null,
        };
        var now = clock.GetUtcNow();
        if (right is null || !Authorized(credential, scope, right.Value, now, out var actor))
            return new(RolloutResultCode.Forbidden);

        var digest = WireJson.Sha256(Encode(request));
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        var lane = LoadLane(db, tx, scope);
        var operation = LoadOperation(db, tx, scope, operationId).Operation;
        if (lane is null || operation is null)
            return new(RolloutResultCode.ScopeUnavailable);
        if (!AdvanceTime(db, tx, scope, now))
            return new(RolloutResultCode.TrustRefused);
        if (Replay(db, tx, scope, operationId, request.EventId, actor, digest) is { } replay)
            return replay;
        if (operation.Revision != request.ExpectedRevision || operation.Revision >= int.MaxValue - 1)
            return new(RolloutResultCode.StaleRevision);
        var ownsLane = lane.ActiveOperationId == operationId;
        var isCurrentHealthy = lane is { ActiveOperationId: null, Admission: RolloutAdmission.Active } &&
            operation.Phase == RolloutPhase.Healthy && lane.ObservedGeneration == operation.Generation &&
            lane.ObservedLock == operation.Plan.DesiredLock && lane.ObservedSessionId == operation.AppliedSessionId;
        if (!ownsLane && !isCurrentHealthy)
            return new(RolloutResultCode.InvalidPhase);

        var candidateTrust = CurrentTrust(scope, operation.Plan.DesiredLock, now);
        RolloutOperation next;
        RolloutLane nextLane;
        switch (request.Decision)
        {
            case RolloutDecision.RequestDrain when operation.Phase == RolloutPhase.Staged:
                if (candidateTrust is null)
                    return new(RolloutResultCode.TrustRefused);
                if (!CanCutOver(db, tx, scope, operation, now))
                    return new(RolloutResultCode.CampaignBlocked);

                next = Next(operation, RolloutPhase.DrainPending);
                next = next with
                {
                    Action = Action(next, RolloutActionKind.DrainOwner, lane.ObservedLock, lane.ObservedGeneration, null, now),
                };
                nextLane = lane with { Admission = RolloutAdmission.Paused };
                break;

            case RolloutDecision.PermitActivation when operation.Phase == RolloutPhase.Drained:
                if (candidateTrust is null)
                    return new(RolloutResultCode.TrustRefused);
                if (!CanCutOver(db, tx, scope, operation, now, alreadyDraining: true))
                    return new(RolloutResultCode.CampaignBlocked);
                if (lane.Admission != RolloutAdmission.Paused || lane.ObservedSessionId != Guid.Empty ||
                    operation.LastObservedAtUtc is not { } drained || drained < now.AddMinutes(-2))
                    return new(RolloutResultCode.HostEvidenceRefused);

                next = Next(operation, RolloutPhase.ApplyPending);
                next = next with
                {
                    Action = Action(next, RolloutActionKind.Apply, operation.Plan.DesiredLock, operation.Generation, candidateTrust, now),
                };
                nextLane = lane;
                break;

            case RolloutDecision.Cancel when operation.Phase is RolloutPhase.StagePending or RolloutPhase.Staged &&
                lane.Admission != RolloutAdmission.Paused:
                next = Next(operation, RolloutPhase.Cancelled);
                nextLane = lane with { ActiveOperationId = null };
                break;

            case RolloutDecision.RefreshHealth when isCurrentHealthy:
                if (candidateTrust is null)
                    return new(RolloutResultCode.TrustRefused);
                if (operation.Action?.ExpiresAtUtc > now)
                    return new(RolloutResultCode.Conflict);
                next = Next(operation, RolloutPhase.Healthy);
                next = next with
                {
                    Action = Action(next, RolloutActionKind.VerifyHealth, operation.Plan.DesiredLock, operation.Generation, candidateTrust, now),
                };
                nextLane = lane;
                break;

            case RolloutDecision.Quarantine when operation.Phase is not (RolloutPhase.Quarantined or RolloutPhase.Cancelled):
                (next, nextLane) = Quarantine(operation, lane, now, "OPERATOR_QUARANTINE");
                break;

            case RolloutDecision.Reconcile:
                if (!NeedsReconciliation(db, tx, scope, operation, candidateTrust, now))
                    return new(RolloutResultCode.InvalidPhase);

                if (operation.Phase is RolloutPhase.StagePending or RolloutPhase.Staged &&
                    lane.Admission == RolloutAdmission.Active && CurrentTrust(scope, lane.ObservedLock, now) is not null)
                {
                    next = Next(operation, RolloutPhase.Cancelled) with { HoldCode = "STAGING_AUTHORITY_EXPIRED" };
                    nextLane = lane with { ActiveOperationId = null };
                }
                else
                {
                    (next, nextLane) = Quarantine(operation, lane, now,
                        candidateTrust is null ? "ROLLOUT_TRUST_UNAVAILABLE" : "INTERRUPTED_ROLLOUT_REQUIRES_FENCE");
                }
                break;

            default:
                return new(RolloutResultCode.InvalidPhase);
        }
        return Commit(db, tx, next, nextLane, request.EventId, actor, digest, null);
    }

    public RolloutResult Observe(RolloutScope scope, ReadOnlyMemory<byte> exactHostProof)
    {
        if (scope is not { Valid: true } || exactHostProof.Length is < 1 or > MaxProofBytes)
            return new(RolloutResultCode.InvalidRequest);
        var now = clock.GetUtcNow();
        var original = exactHostProof.ToArray();
        var observed = authority.VerifyHostObservation(scope, original, now);
        if (!Authentic(observed, scope, now) || observed is null || observed.OperationId == Guid.Empty ||
            observed.ActionId == Guid.Empty)
            return new(RolloutResultCode.HostEvidenceRefused);

        var digest = WireJson.Sha256(original);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        var lane = LoadLane(db, tx, scope);
        var operation = LoadOperation(db, tx, scope, observed.OperationId).Operation;
        if (lane is null || operation is null)
            return new(RolloutResultCode.ScopeUnavailable);
        if (!AdvanceTime(db, tx, scope, now))
            return new(RolloutResultCode.TrustRefused);
        if (Replay(db, tx, scope, observed.OperationId, observed.EvidenceId, null, digest) is { } replay)
            return replay;
        if (observed.ObservedAtUtc < now.AddMinutes(-5))
            return new(RolloutResultCode.HostEvidenceRefused);
        if (operation.Revision != observed.ExpectedRevision || operation.Revision >= int.MaxValue - 1)
            return new(RolloutResultCode.StaleRevision);
        var refreshingHealthy = lane is { ActiveOperationId: null, Admission: RolloutAdmission.Active } &&
            operation.Phase == RolloutPhase.Healthy && operation.Action?.Kind == RolloutActionKind.VerifyHealth &&
            lane.ObservedGeneration == operation.Generation && lane.ObservedSessionId == operation.AppliedSessionId &&
            lane.ObservedLock == operation.Plan.DesiredLock;
        if ((lane.ActiveOperationId != observed.OperationId && !refreshingHealthy) || operation.Action is not { } pending ||
            pending.ActionId != observed.ActionId || pending.LockSha256 != observed.LockSha256 ||
            pending.Generation != observed.Generation || observed.ObservedAtUtc < pending.IssuedAtUtc ||
            observed.TrustEpoch != pending.TrustEpoch)
            return new(RolloutResultCode.HostEvidenceRefused);
        if (pending.ExpiresAtUtc <= now)
            return new(RolloutResultCode.ActionExpired);

        RolloutTrust? trust = null;
        if (pending.Kind is RolloutActionKind.Stage or RolloutActionKind.Apply or RolloutActionKind.VerifyHealth &&
            observed.Fact != RolloutFact.HealthFailed)
        {
            trust = CurrentTrust(scope, pending.ExactLock, now);
            if (trust is null || trust.Epoch != pending.TrustEpoch || trust.VerificationSha256 != pending.TrustEvidenceSha256)
                return new(RolloutResultCode.TrustRefused);
            if (pending.Kind == RolloutActionKind.Apply && !CanCutOver(db, tx, scope, operation, now, alreadyDraining: true))
                return new(RolloutResultCode.CampaignBlocked);
        }

        var withEvidence = operation with
        {
            LastObservationSha256 = observed.ObservationSha256,
            LastObservedAtUtc = observed.ObservedAtUtc,
        };
        RolloutOperation next;
        RolloutLane nextLane;
        switch (pending.Kind, observed.Fact)
        {
            case (RolloutActionKind.Stage, RolloutFact.StageVerified) when observed.SessionId == Guid.Empty:
                next = Next(withEvidence, RolloutPhase.Staged);
                nextLane = lane;
                break;

            case (RolloutActionKind.DrainOwner, RolloutFact.DrainObserved)
                when observed.SessionId == pending.PriorSessionId && lane.ObservedSessionId == operation.PreviousSessionId:
                next = Next(withEvidence, RolloutPhase.Drained);
                nextLane = lane with { ObservedSessionId = Guid.Empty, Admission = RolloutAdmission.Paused };
                break;

            case (RolloutActionKind.Apply, RolloutFact.Applied)
                when observed.SessionId != Guid.Empty && observed.SessionId != operation.PreviousSessionId &&
                     lane.Admission == RolloutAdmission.Paused && lane.ObservedSessionId == Guid.Empty:
                next = Next(withEvidence, RolloutPhase.HealthPending) with { AppliedSessionId = observed.SessionId };
                next = next with
                {
                    Action = Action(next, RolloutActionKind.VerifyHealth, operation.Plan.DesiredLock, operation.Generation, trust, now),
                };
                nextLane = lane with
                {
                    ObservedLock = operation.Plan.DesiredLock, ObservedGeneration = operation.Generation,
                    ObservedSessionId = observed.SessionId,
                };
                break;

            case (RolloutActionKind.VerifyHealth, RolloutFact.HealthVerified) when observed.SessionId == operation.AppliedSessionId &&
                lane.ObservedSessionId == observed.SessionId && observed.SessionId != Guid.Empty:
                next = Next(withEvidence, RolloutPhase.Healthy);
                nextLane = lane with { Admission = RolloutAdmission.Active, ActiveOperationId = null, LastQuarantineOperationId = null };
                break;

            case (RolloutActionKind.VerifyHealth, RolloutFact.HealthFailed) when observed.SessionId == operation.AppliedSessionId &&
                observed.SessionId != Guid.Empty:
                (next, nextLane) = Quarantine(withEvidence, lane, now, "HOST_HEALTH_FAILED");
                break;

            case (RolloutActionKind.Quarantine, RolloutFact.QuarantineVerified) when observed.SessionId == Guid.Empty:
                next = Next(withEvidence, RolloutPhase.Quarantined);
                nextLane = lane with
                {
                    Admission = RolloutAdmission.Quarantined, ObservedSessionId = Guid.Empty, ActiveOperationId = null,
                    LastQuarantineOperationId = operation.Plan.OperationId,
                };
                break;

            default:
                return new(RolloutResultCode.HostEvidenceRefused);
        }

        return Commit(db, tx, next, nextLane, observed.EvidenceId, null, digest, original);
    }

    private static RolloutOperation Next(RolloutOperation op, RolloutPhase phase) =>
        op with { Revision = op.Revision + 1, Phase = phase, Action = null };

    private static (RolloutOperation Operation, RolloutLane Lane) Quarantine(RolloutOperation operation, RolloutLane lane,
        DateTimeOffset now, string code)
    {
        var next = Next(operation, RolloutPhase.QuarantinePending) with { HoldCode = code };
        next = next with
        {
            Action = Action(next, RolloutActionKind.Quarantine, operation.Plan.DesiredLock, lane.FenceGeneration, null, now),
        };
        return (next, lane with { Admission = RolloutAdmission.Paused, ActiveOperationId = operation.Plan.OperationId });
    }

    private static RolloutResult Commit(SqliteConnection db, SqliteTransaction tx, RolloutOperation operation, RolloutLane lane,
        Guid eventId, Guid? actor, string digest, byte[]? original)
    {
        UpdateOperation(db, tx, operation);
        UpdateLane(db, tx, lane);
        RecordDecision(db, tx, operation, eventId, actor, digest, original);
        tx.Commit();
        return new(RolloutResultCode.Recorded, operation);
    }

    private bool NeedsReconciliation(SqliteConnection db, SqliteTransaction tx, RolloutScope scope, RolloutOperation operation,
        RolloutTrust? trust, DateTimeOffset now)
    {
        if (operation.Phase == RolloutPhase.QuarantinePending)
            return operation.Action?.ExpiresAtUtc <= now;
        if (operation.Phase == RolloutPhase.Healthy)
            return trust is null;
        if (operation.Action is { } action && (action.ExpiresAtUtc <= now ||
            (action.TrustEpoch > 0 && (trust is null || action.TrustEpoch != trust.Epoch ||
                action.TrustEvidenceSha256 != trust.VerificationSha256))))
            return true;
        if (operation.Phase == RolloutPhase.Drained && operation.LastObservedAtUtc < now.AddMinutes(-2))
            return true;

        return trust is null || !PolicyStillApproved(db, scope, operation, now, tx);
    }

    private bool PolicyStillApproved(SqliteConnection db, RolloutScope scope, RolloutOperation operation, DateTimeOffset now,
        SqliteTransaction? tx = null)
    {
        var current = authority.ReadPolicy(scope, operation.Plan.CampaignId, now);
        return current?.Valid(operation.Plan.CampaignId, operation.Plan.DesiredLock.ComputeSha256(), now) == true &&
            LoadPolicy(db, tx, scope, operation.Plan.CampaignId) == current;
    }

    private bool CanCutOver(SqliteConnection db, SqliteTransaction tx, RolloutScope scope, RolloutOperation operation,
        DateTimeOffset now, bool alreadyDraining = false)
    {
        var policy = LoadPolicy(db, tx, scope, operation.Plan.CampaignId);
        if (policy is null || !PolicyStillApproved(db, scope, operation, now, tx))
            return false;
        var counts = Progress(db, tx, scope, policy.CampaignId, now);
        return counts.Failed <= policy.FailureBudget &&
            (alreadyDraining ? counts.CuttingOver <= policy.MaximumConcurrentCutovers : counts.CuttingOver < policy.MaximumConcurrentCutovers) &&
            (operation.Plan.Ring == RolloutRing.Canary || counts.Healthy >= policy.RequiredHealthyCanaries);
    }

    private static CampaignProgress Progress(SqliteConnection db, SqliteTransaction tx, RolloutScope scope, Guid id,
        DateTimeOffset now)
    {
        using var query = Command(db, tx, """
            SELECT count(CASE WHEN o.ring=$canary THEN 1 END),
                count(CASE WHEN o.ring=$canary AND o.phase=$healthy
                    AND json_extract(CAST(l.snapshot AS TEXT),'$.admission')=$active
                    AND json_extract(CAST(l.snapshot AS TEXT),'$.observedGeneration')=json_extract(CAST(o.snapshot AS TEXT),'$.generation')
                    AND julianday(json_extract(CAST(o.snapshot AS TEXT),'$.lastObservedAtUtc'))>=julianday($fresh) THEN 1 END),
                count(CASE WHEN o.phase IN ($drain,$drained,$apply,$verify,$quarantine) THEN 1 END),
                count(CASE WHEN o.phase IN ($quarantine,$quarantined) THEN 1 END)
            FROM rollout_operation o JOIN rollout_lane l USING (tenant,facility,device)
            WHERE o.tenant=$tenant AND o.facility=$facility AND o.campaign=$campaign
            """, Scope(scope, ("campaign", id.ToString("D")), ("canary", RolloutRing.Canary), ("healthy", RolloutPhase.Healthy),
                ("active", RolloutAdmission.Active), ("fresh", WireJson.Utc(now.AddMinutes(-5))),
                ("drain", RolloutPhase.DrainPending), ("drained", RolloutPhase.Drained), ("apply", RolloutPhase.ApplyPending),
                ("verify", RolloutPhase.HealthPending), ("quarantine", RolloutPhase.QuarantinePending),
                ("quarantined", RolloutPhase.Quarantined)));
        using var row = query.ExecuteReader();
        row.Read();
        return new CampaignProgress(row.GetInt32(0), row.GetInt32(1), row.GetInt32(2), row.GetInt32(3));
    }

    private sealed record CampaignProgress(int Enrolled, int Healthy, int CuttingOver, int Failed);
}
