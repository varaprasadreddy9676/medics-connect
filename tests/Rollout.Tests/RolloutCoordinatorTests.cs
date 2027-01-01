using System.Security.Cryptography;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Rollout;
using Xunit;

namespace DeviceConnect.Rollout.Tests;

public sealed class RolloutCoordinatorTests : IDisposable
{
    private readonly string directory = Directory.CreateTempSubdirectory("dc-rollout-").FullName;
    private readonly FixtureClock clock = new();
    private readonly FixtureAuthority authority = new();
    private readonly Guid tenant = Guid.NewGuid();
    private readonly Guid facility = Guid.NewGuid();

    private readonly ExactPluginLock prior = new("dc.fixture.parser", "1.0.0", "parser", "linux", "x64", 1, 0,
        new string('1', 64), new string('2', 64), new string('3', 64), new string('4', 64), new string('5', 64));
    private readonly ExactPluginLock desired = new("dc.fixture.parser", "1.1.0", "parser", "linux", "x64", 1, 0,
        new string('1', 64), new string('6', 64), new string('7', 64), new string('8', 64), new string('9', 64));

    [Fact]
    public void ExactPlanReplaysAndOnlySignedPhysicalEvidenceEnablesTheNewSession()
    {
        var store = Open();
        var site = Configure(store);
        var independent = Configure(store);
        var campaign = Campaign(desired);
        var planned = Plan(store, site, desired, campaign, RolloutRing.Canary);
        Assert.Equal(2, planned.Generation);
        Assert.Equal(RolloutResultCode.ExactReplay, store.Plan(site.Scope, planned.Plan, site.Operator).Code);
        Assert.Equal(RolloutResultCode.Conflict,
            store.Plan(site.Scope, planned.Plan with { Ring = RolloutRing.Stable }, site.Operator).Code);
        Assert.Null(store.ReadHostAction(site.Scope, planned.Plan.OperationId, independent.Host));

        Assert.True(Permit(store, site, 1, site.BaselineSession, prior));
        Assert.False(Permit(store, site, 2, site.BaselineSession, desired));
        var action = Assert.IsType<RolloutHostAction>(store.ReadHostAction(site.Scope, planned.Plan.OperationId, site.Host));
        var proof = Observation(action, RolloutFact.StageVerified);
        var altered = authority.Sign(proof with { Scope = independent.Scope });
        Assert.Equal(RolloutResultCode.HostEvidenceRefused, store.Observe(site.Scope, altered).Code);
        Assert.Equal(RolloutResultCode.HostEvidenceRefused, store.Observe(site.Scope, Serialize(proof)).Code);
        var exact = authority.Sign(proof);
        var stage = Recorded(store.Observe(site.Scope, exact), RolloutPhase.Staged);
        Assert.Equal(RolloutResultCode.ExactReplay, store.Observe(site.Scope, exact).Code);
        Assert.True(Permit(store, site, 1, site.BaselineSession, prior));
        Assert.Equal(RolloutResultCode.InvalidPhase, Decide(store, site, stage, RolloutDecision.PermitActivation).Code);

        var drainRequest = new RolloutMutation(Guid.NewGuid(), stage.Revision, RolloutDecision.RequestDrain);
        var drain = Recorded(store.Decide(site.Scope, stage.Plan.OperationId, drainRequest, site.Operator), RolloutPhase.DrainPending);
        Assert.False(Permit(store, site, 1, site.BaselineSession, prior));
        Assert.True(Permit(store, independent, 1, independent.BaselineSession, prior));
        Assert.Equal(RolloutResultCode.ExactReplay, store.Decide(site.Scope, stage.Plan.OperationId, drainRequest, site.Operator).Code);
        Assert.Equal(RolloutResultCode.StaleRevision, Decide(store, site, stage, RolloutDecision.RequestDrain).Code);
        Assert.Equal(RolloutResultCode.HostEvidenceRefused,
            Observe(store, site, drain, RolloutFact.DrainObserved, Guid.NewGuid()).Code);

        var closed = Recorded(Observe(store, site, drain, RolloutFact.DrainObserved, site.BaselineSession), RolloutPhase.Drained);
        var apply = Recorded(Decide(store, site, closed, RolloutDecision.PermitActivation), RolloutPhase.ApplyPending);
        var restarted = Open();
        Assert.Equal(apply.Action, restarted.ReadHostAction(site.Scope, apply.Plan.OperationId, site.Host));
        var newSession = Guid.NewGuid();
        var health = Recorded(Observe(restarted, site, apply, RolloutFact.Applied, newSession), RolloutPhase.HealthPending);
        Assert.False(Permit(restarted, site, 2, newSession, desired));
        Assert.Equal(newSession, health.Action?.ExpectedSessionId);
        var healthy = Recorded(Observe(restarted, site, health, RolloutFact.HealthVerified, newSession), RolloutPhase.Healthy);
        Assert.True(Permit(restarted, site, 2, newSession, desired));
        Assert.False(Permit(restarted, site, 1, site.BaselineSession, prior));
        Assert.Equal(prior, healthy.PreviousLock);
        Assert.Equal(RolloutResultCode.Forbidden, store.RegisterBaseline(independent.Scope, prior, site.Operator,
            authority.Sign(Observation(apply.Action!, RolloutFact.BaselineObserved))));
    }

    [Fact]
    public void StableRingWaitsForFreshHealthyCanaryAndCutoversAreBoundedAcrossIndependentLanes()
    {
        var store = Open();
        var canary = Configure(store);
        var second = Configure(store);
        var stable = Configure(store);
        var overflow = Configure(store);
        var campaign = Campaign(desired, maximumCanaries: 2);
        var a = Stage(store, canary, Plan(store, canary, desired, campaign, RolloutRing.Canary));
        var b = Stage(store, second, Plan(store, second, desired, campaign, RolloutRing.Canary));
        var c = Stage(store, stable, Plan(store, stable, desired, campaign, RolloutRing.Stable));
        Assert.Equal(RolloutResultCode.CampaignBlocked, store.Plan(overflow.Scope,
            new RolloutPlan(Guid.NewGuid(), campaign, RolloutRing.Canary, 1, desired), overflow.Operator).Code);
        Assert.Equal(RolloutResultCode.CampaignBlocked, Decide(store, stable, c, RolloutDecision.RequestDrain).Code);
        var draining = Recorded(Decide(store, canary, a, RolloutDecision.RequestDrain), RolloutPhase.DrainPending);
        Assert.Equal(RolloutResultCode.CampaignBlocked, Decide(store, second, b, RolloutDecision.RequestDrain).Code);
        Assert.True(Permit(store, second, 1, second.BaselineSession, prior));

        var canaryHealthy = Finish(store, canary, draining, canary.BaselineSession);
        Assert.Equal(RolloutPhase.Healthy, canaryHealthy.Phase);
        clock.Advance(TimeSpan.FromMinutes(6));
        Assert.Equal(RolloutResultCode.CampaignBlocked, Decide(store, stable, c, RolloutDecision.RequestDrain).Code);
        var refresh = Recorded(Decide(store, canary, canaryHealthy, RolloutDecision.RefreshHealth), RolloutPhase.Healthy);
        Assert.True(Permit(store, canary, 2, canaryHealthy.AppliedSessionId, desired));
        Recorded(Observe(store, canary, refresh, RolloutFact.HealthVerified, canaryHealthy.AppliedSessionId), RolloutPhase.Healthy);
        Assert.Equal(RolloutPhase.DrainPending,
            Recorded(Decide(store, stable, c, RolloutDecision.RequestDrain), RolloutPhase.DrainPending).Phase);
        Assert.True(Permit(store, second, 1, second.BaselineSession, prior));
    }

    [Fact]
    public void RevokedInterruptedActivationCannotResumeAndCompensationUsesNewGenerationOnlyAfterPhysicalQuarantine()
    {
        var store = Open();
        var site = Configure(store);
        var another = Configure(store);
        var planned = Plan(store, site, desired, Campaign(desired), RolloutRing.Canary);
        var staged = Stage(store, site, planned);
        var drain = Recorded(Decide(store, site, staged, RolloutDecision.RequestDrain), RolloutPhase.DrainPending);
        var drained = Recorded(Observe(store, site, drain, RolloutFact.DrainObserved, site.BaselineSession), RolloutPhase.Drained);
        var apply = Recorded(Decide(store, site, drained, RolloutDecision.PermitActivation), RolloutPhase.ApplyPending);
        authority.Revoked.Add(desired.ComputeSha256());
        var restarted = Open();
        Assert.Null(restarted.ReadHostAction(site.Scope, planned.Plan.OperationId, site.Host));
        Assert.Equal(RolloutResultCode.TrustRefused, Observe(restarted, site, apply, RolloutFact.Applied, Guid.NewGuid()).Code);
        clock.Advance(TimeSpan.FromMinutes(3));
        Assert.Equal(RolloutResultCode.ActionExpired, Observe(restarted, site, apply, RolloutFact.Applied, Guid.NewGuid()).Code);
        var quarantine = Recorded(Decide(restarted, site, apply, RolloutDecision.Reconcile), RolloutPhase.QuarantinePending);
        Assert.Equal(2, quarantine.Action?.Generation);
        Assert.Equal(RolloutResultCode.HostEvidenceRefused,
            Observe(restarted, site, quarantine, RolloutFact.QuarantineVerified, site.BaselineSession).Code);

        var compensationCampaign = Campaign(prior);
        var compensation = new RolloutPlan(Guid.NewGuid(), compensationCampaign, RolloutRing.Canary, 2, prior,
            planned.Plan.OperationId);
        Assert.Equal(RolloutResultCode.Conflict, restarted.Plan(site.Scope, compensation, site.Operator).Code);
        Assert.False(Permit(restarted, site, 1, site.BaselineSession, prior));
        Assert.True(Permit(restarted, another, 1, another.BaselineSession, prior));

        Recorded(Observe(restarted, site, quarantine, RolloutFact.QuarantineVerified, Guid.Empty), RolloutPhase.Quarantined);
        Assert.Equal(RolloutAdmission.Quarantined, restarted.ReadLane(site.Scope, site.Operator)?.Admission);
        authority.Revoked.Add(prior.ComputeSha256());
        Assert.Equal(RolloutResultCode.TrustRefused, restarted.Plan(site.Scope, compensation, site.Operator).Code);
        authority.Revoked.Remove(prior.ComputeSha256());
        var recovery = Recorded(restarted.Plan(site.Scope, compensation, site.Operator), RolloutPhase.StagePending);
        Assert.Equal(3, recovery.Generation);
        var ready = Stage(restarted, site, recovery);
        var newDrain = Recorded(Decide(restarted, site, ready, RolloutDecision.RequestDrain), RolloutPhase.DrainPending);
        var healthy = Finish(restarted, site, newDrain, Guid.Empty);
        Assert.True(Permit(restarted, site, 3, healthy.AppliedSessionId, prior));
        Assert.False(Permit(restarted, site, 1, site.BaselineSession, prior));
        Assert.Equal(RolloutPhase.Quarantined, restarted.Read(site.Scope, planned.Plan.OperationId, site.Operator)?.Phase);
    }

    [Fact]
    public void PersistedHighWaterRefusesAcquisitionAndActivationAfterClockRollback()
    {
        var store = Open();
        var site = Configure(store);
        var campaign = Campaign(desired);
        var plan = Plan(store, site, desired, campaign, RolloutRing.Canary);
        clock.Advance(TimeSpan.FromSeconds(10));
        Assert.NotNull(store.ReadHostAction(site.Scope, plan.Plan.OperationId, site.Host));
        clock.Advance(TimeSpan.FromSeconds(-6));

        var restarted = Open();
        Assert.Null(restarted.ReadHostAction(site.Scope, plan.Plan.OperationId, site.Host));
        Assert.False(Permit(restarted, site, 1, site.BaselineSession, prior));
        Assert.Equal(RolloutResultCode.TrustRefused, Observe(restarted, site, plan, RolloutFact.StageVerified).Code);
        clock.Advance(TimeSpan.FromSeconds(7));
        Assert.True(Permit(restarted, site, 1, site.BaselineSession, prior));
    }

    private RolloutCoordinator Open() => new(Path.Combine(directory, "rollout.sqlite"), authority, clock);

    private Site Configure(RolloutCoordinator database)
    {
        var scope = new RolloutScope(tenant, facility, Guid.NewGuid(), Guid.NewGuid());
        var site = new Site(scope, Guid.NewGuid(), authority.Grant(scope, host: false), authority.Grant(scope, host: true));
        var proof = new RolloutHostObservation(Guid.NewGuid(), scope, Guid.Empty, Guid.Empty, 0, RolloutFact.BaselineObserved,
            prior.ComputeSha256(), 1, site.BaselineSession, 1, new string('a', 64), clock.GetUtcNow());
        Assert.Equal(RolloutResultCode.Recorded, database.RegisterBaseline(scope, prior, site.Operator, authority.Sign(proof)));
        return site;
    }

    private Guid Campaign(ExactPluginLock exact, int maximumCanaries = 1)
    {
        var campaign = Guid.NewGuid();
        authority.Policies.Add(campaign, new RolloutPolicy(campaign, exact.ComputeSha256(), clock.GetUtcNow(),
            clock.GetUtcNow().AddHours(1), maximumCanaries, 1, 1, 0));
        return campaign;
    }

    private RolloutOperation Plan(RolloutCoordinator store, Site site, ExactPluginLock exact, Guid campaign, RolloutRing ring) =>
        Recorded(store.Plan(site.Scope, new RolloutPlan(Guid.NewGuid(), campaign, ring, 1, exact), site.Operator),
            RolloutPhase.StagePending);

    private RolloutOperation Stage(RolloutCoordinator store, Site site, RolloutOperation op) =>
        Recorded(Observe(store, site, op, RolloutFact.StageVerified), RolloutPhase.Staged);

    private RolloutOperation Finish(RolloutCoordinator store, Site site, RolloutOperation drain, Guid priorSession)
    {
        var disposed = Recorded(Observe(store, site, drain, RolloutFact.DrainObserved, priorSession), RolloutPhase.Drained);
        var apply = Recorded(Decide(store, site, disposed, RolloutDecision.PermitActivation), RolloutPhase.ApplyPending);
        var session = Guid.NewGuid();
        var health = Recorded(Observe(store, site, apply, RolloutFact.Applied, session), RolloutPhase.HealthPending);
        return Recorded(Observe(store, site, health, RolloutFact.HealthVerified, session), RolloutPhase.Healthy);
    }

    private static RolloutResult Decide(RolloutCoordinator store, Site site, RolloutOperation op, RolloutDecision decision) =>
        store.Decide(site.Scope, op.Plan.OperationId, new RolloutMutation(Guid.NewGuid(), op.Revision, decision), site.Operator);

    private RolloutResult Observe(RolloutCoordinator store, Site site, RolloutOperation op, RolloutFact fact, Guid session = default) =>
        store.Observe(site.Scope, authority.Sign(Observation(op.Action!, fact, session)));

    private RolloutHostObservation Observation(RolloutHostAction action, RolloutFact fact, Guid session = default) =>
        new(Guid.NewGuid(), action.Scope, action.OperationId, action.ActionId, action.ExpectedRevision, fact,
            action.LockSha256, action.Generation, session, action.TrustEpoch, new string('b', 64), clock.GetUtcNow());

    private static bool Permit(RolloutCoordinator store, Site site, long generation, Guid session, ExactPluginLock exact) =>
        store.PermitExistingSession(site.Scope, generation, session, exact.ComputeSha256(), site.Host);

    private static RolloutOperation Recorded(RolloutResult result, RolloutPhase phase)
    {
        Assert.Equal(RolloutResultCode.Recorded, result.Code);
        var value = Assert.IsType<RolloutOperation>(result.Operation);
        Assert.Equal(phase, value.Phase);
        return value;
    }

    private static byte[] Serialize<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, WireJson.Options);

    public void Dispose() => Directory.Delete(directory, recursive: true);

    private sealed record Site(RolloutScope Scope, Guid BaselineSession, byte[] Operator, byte[] Host);

    private sealed class FixtureClock : TimeProvider
    {
        private DateTimeOffset now = new(2027, 1, 1, 10, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => now;
        internal void Advance(TimeSpan duration) => now += duration;
    }

    private sealed class FixtureAuthority : IRolloutAuthority
    {
        private readonly byte[] secret = RandomNumberGenerator.GetBytes(32);
        private readonly Dictionary<string, (RolloutScope Scope, Guid Actor, bool Host)> permissions = [];
        internal Dictionary<Guid, RolloutPolicy> Policies { get; } = [];
        internal HashSet<string> Revoked { get; } = [];

        internal byte[] Grant(RolloutScope scope, bool host)
        {
            var credential = RandomNumberGenerator.GetBytes(32);
            permissions.Add(WireJson.Sha256(credential), (scope, Guid.NewGuid(), host));
            return credential;
        }

        public Guid? Authorize(ReadOnlyMemory<byte> credential, RolloutScope scope, RolloutRight right, DateTimeOffset now) =>
            permissions.TryGetValue(WireJson.Sha256(credential.Span), out var bound) && bound.Scope == scope &&
                bound.Host == (right is RolloutRight.Observe or RolloutRight.CheckAcquisition) ? bound.Actor : null;

        public RolloutTrust? ReadTrust(RolloutScope scope, ExactPluginLock exactLock, DateTimeOffset now)
        {
            var digest = exactLock.ComputeSha256();
            return Revoked.Contains(digest) ? null : new RolloutTrust(digest, 1, digest, now.AddMinutes(5),
                true, true, true, true, true);
        }

        public RolloutPolicy? ReadPolicy(RolloutScope scope, Guid campaignId, DateTimeOffset now) => Policies.GetValueOrDefault(campaignId);

        internal byte[] Sign(RolloutHostObservation value)
        {
            var body = Serialize(value);
            return [.. HMACSHA256.HashData(secret, body), .. body];
        }

        public RolloutHostObservation? VerifyHostObservation(RolloutScope scope, ReadOnlyMemory<byte> exactProof, DateTimeOffset now)
        {
            if (exactProof.Length < 33 || !CryptographicOperations.FixedTimeEquals(exactProof.Span[..32],
                HMACSHA256.HashData(secret, exactProof.Span[32..])))
                return null;
            return JsonSerializer.Deserialize<RolloutHostObservation>(exactProof.Span[32..], WireJson.Options);
        }
    }
}
