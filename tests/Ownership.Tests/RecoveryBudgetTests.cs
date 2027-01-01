using DeviceConnect.Edge.Ownership;
using Xunit;

namespace DeviceConnect.Ownership.Tests;

public sealed class RecoveryBudgetTests
{
    [Fact]
    public void BoundedAttemptsSurviveRestartAndOnlyVerifiedHealthResolvesAnIncident()
    {
        using var fixture = new SyntheticFixture();
        var path = Path.Combine(fixture.Directory.FullName, "recovery.db");
        var policy = Policy(fixture);
        var firstHost = new RecoveryBudget(path, fixture.Clock);
        var first = firstHost.Claim(policy, RecoveryFailureClass.PassiveTransportDisconnected).Attempt!;
        Assert.Equal(1, first.AttemptNumber);

        var restarted = new RecoveryBudget(path, fixture.Clock);
        Assert.Equal("RECOVERY_ATTEMPT_IN_FLIGHT",
            restarted.Claim(policy, RecoveryFailureClass.PassiveTransportDisconnected).Code);
        fixture.Clock.Advance(TimeSpan.FromSeconds(6));
        var second = restarted.Claim(policy, RecoveryFailureClass.PassiveTransportDisconnected).Attempt!;
        Assert.Equal(first.IncidentId, second.IncidentId);
        Assert.Equal(2, second.AttemptNumber);
        Assert.False(restarted.Complete(policy, first, Probe(fixture, RecoveryProbeState.Healthy)));
        Assert.False(restarted.Complete(policy, second, Probe(fixture, RecoveryProbeState.Healthy) with { EvidenceId = Guid.Empty }));
        Assert.True(restarted.Complete(policy, second, Probe(fixture, RecoveryProbeState.StillFailing)));

        var again = new RecoveryBudget(path, fixture.Clock);
        Assert.Equal("RECOVERY_ATTEMPTS_EXHAUSTED",
            again.Claim(policy, RecoveryFailureClass.PassiveTransportDisconnected).Code);
        Assert.Equal("RECOVERY_INTERVENTION_REQUIRED",
            again.Claim(policy, RecoveryFailureClass.PassiveTransportDisconnected).Code);

        var other = again.Claim(policy, RecoveryFailureClass.IsolatedParserStopped).Attempt!;
        Assert.NotEqual(first.IncidentId, other.IncidentId);
        Assert.True(again.Complete(policy, other, Probe(fixture, RecoveryProbeState.Healthy)));
        var afterHealth = again.Claim(policy, RecoveryFailureClass.IsolatedParserStopped).Attempt!;
        Assert.NotEqual(other.IncidentId, afterHealth.IncidentId);
        Assert.Equal(1, afterHealth.AttemptNumber);
    }

    [Fact]
    public void OwnershipLossOrUncertainCommitCannotBecomeAnAutomaticAction()
    {
        using var fixture = new SyntheticFixture();
        var budget = new RecoveryBudget(Path.Combine(fixture.Directory.FullName, "recovery.db"), fixture.Clock);
        var policy = Policy(fixture);
        Assert.Equal("RECOVERY_INTERVENTION_REQUIRED", budget.Claim(policy, RecoveryFailureClass.OwnershipUncertain).Code);
        Assert.Equal("RECOVERY_INTERVENTION_REQUIRED", budget.Claim(policy, RecoveryFailureClass.ConsumerCommitUncertain).Code);
        var attempt = budget.Claim(policy, RecoveryFailureClass.IsolatedParserStopped).Attempt!;
        Assert.True(budget.Complete(policy, attempt, Probe(fixture, RecoveryProbeState.Uncertain)));
        Assert.Equal("RECOVERY_INTERVENTION_REQUIRED", budget.Claim(policy, RecoveryFailureClass.IsolatedParserStopped).Code);
    }

    [Fact]
    public void DurableWallRollbackAndUngrantableFailureActionFailClosed()
    {
        using var fixture = new SyntheticFixture();
        var budget = new RecoveryBudget(Path.Combine(fixture.Directory.FullName, "recovery.db"), fixture.Clock);
        var policy = Policy(fixture);
        budget.Claim(policy, RecoveryFailureClass.PassiveTransportDisconnected);
        fixture.Clock.MoveWall(TimeSpan.FromSeconds(-1));
        Assert.Equal("RECOVERY_CLOCK_ROLLBACK", budget.Claim(policy, RecoveryFailureClass.PassiveTransportDisconnected).Code);

        var forbidden = new RecoveryRule(RecoveryFailureClass.ConsumerCommitUncertain, RecoveryAction.RetryExactReceipt,
            2, 60, 1, 3, 4);
        Assert.Equal("RECOVERY_POLICY_INVALID", Assert.Throws<OwnershipRefusedException>(() =>
            Policy(fixture, forbidden)).Code);
    }

    private static VerifiedRecoveryPolicy Policy(SyntheticFixture fixture, RecoveryRule? replacement = null)
    {
        var now = fixture.Clock.GetUtcNow();
        var policy = new AutonomousRecoveryPolicy("2.0", Guid.NewGuid(), 1, fixture.Scope, now.AddMinutes(-1),
            now.AddHours(1), [replacement ??
                new RecoveryRule(RecoveryFailureClass.PassiveTransportDisconnected, RecoveryAction.ReconnectPassiveTransport,
                    2, 60, 1, 4, 5),
                new RecoveryRule(RecoveryFailureClass.IsolatedParserStopped, RecoveryAction.RestartApprovedIsolatedParser,
                    2, 60, 1, 4, 5)]);
        return VerifiedRecoveryPolicy.Verify(fixture.Sign(policy), fixture.Authority(OwnershipAuthorityRole.RecoveryPolicy),
            fixture.Scope, now);
    }

    private static RecoveryProbe Probe(SyntheticFixture fixture, RecoveryProbeState state) =>
        new(Guid.NewGuid(), fixture.Scope, fixture.Clock.GetUtcNow(), state);
}
