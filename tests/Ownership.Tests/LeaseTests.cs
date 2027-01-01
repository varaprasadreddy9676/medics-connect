using DeviceConnect.Edge.Ownership;
using Xunit;

namespace DeviceConnect.Ownership.Tests;

public sealed class LeaseTests
{
    [Fact]
    public void ExclusiveOwnerFencesASecondProcessLockAndRequiresDurableAck()
    {
        using var fixture = new SyntheticFixture();
        using var anchor = fixture.CreateAnchor();
        var ledger = new OwnershipLedger(Path.Combine(fixture.Directory.FullName, "lease.db"), anchor);
        var grant = fixture.Grant();
        var original = fixture.Transport();
        using var first = fixture.Open(fixture.Controller(ledger), grant, original);

        var challenger = fixture.Controller(ledger);
        var (assignment, proof) = fixture.Authorize(challenger, grant);
        var second = Assert.Throws<OwnershipRefusedException>(() => challenger.Open(assignment, proof,
            () => throw new InvalidOperationException("The losing contender must not open the physical device.")));
        Assert.Equal("LOCAL_DEVICE_BUSY", second.Code);

        Assert.True(first.Permit(AcquisitionOperation.Receive).Allowed);
        Assert.Equal("OWNERSHIP_DURABLE_COMMIT_REQUIRED",
            first.Permit(AcquisitionOperation.AcknowledgeDurableFrame).Reason);
        var commit = new DurableCaptureCommit(Guid.NewGuid(), first.AssignmentId, first.Generation, first.PhysicalSessionId);
        Assert.True(first.Permit(AcquisitionOperation.AcknowledgeDurableFrame, commit).Allowed);
        Assert.Equal("OWNERSHIP_DURABLE_COMMIT_REQUIRED",
            first.Permit(AcquisitionOperation.AcknowledgeDurableFrame, commit with { Generation = 2 }).Reason);
    }

    [Fact]
    public void OfflineLeaseExpiresAndCannotResumeOrPerformActiveCapture()
    {
        using var fixture = new SyntheticFixture();
        using var anchor = fixture.CreateAnchor();
        var ledger = new OwnershipLedger(Path.Combine(fixture.Directory.FullName, "lease.db"), anchor);
        var transport = fixture.Transport();
        var grant = fixture.Grant();
        var controller = fixture.Controller(ledger);
        var (form, proof) = fixture.Authorize(controller, grant);
        using var owner = controller.Open(form, proof, () => transport);

        owner.MarkCloudDisconnected();
        fixture.Clock.Advance(TimeSpan.FromSeconds(5));
        Assert.True(owner.Permit(AcquisitionOperation.Receive).Allowed);
        Assert.Equal("OWNERSHIP_ACTIVE_CAPTURE_NOT_GRANTED",
            owner.Permit(AcquisitionOperation.ActiveCaptureCommand).Reason);
        var commit = new DurableCaptureCommit(Guid.NewGuid(), owner.AssignmentId, owner.Generation, owner.PhysicalSessionId);
        Assert.Equal("OWNERSHIP_ACK_NOT_GRANTED", owner.Permit(AcquisitionOperation.AcknowledgeDurableFrame, commit).Reason);

        fixture.Clock.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal("OWNERSHIP_LEASE_EXPIRED", owner.Permit(AcquisitionOperation.Receive).Reason);
        Assert.True(transport.Closed);
        Assert.Equal("OWNERSHIP_FRESH_CHALLENGE_REQUIRED", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Controller(ledger).Open(form, proof, () => fixture.Transport())).Code);
    }

    [Fact]
    public void VerificationRejectsAlteredSignatureScopeAndUncertifiedPhysicalEvidence()
    {
        using var fixture = new SyntheticFixture();
        using var anchor = fixture.CreateAnchor();
        var ledger = new OwnershipLedger(Path.Combine(fixture.Directory.FullName, "lease.db"), anchor);
        var controller = fixture.Controller(ledger);
        var (signed, proof) = fixture.Authorize(controller, fixture.Grant());
        signed.Content[^1] ^= 1;
        Assert.Equal("SIGNED_DOCUMENT_INVALID", Assert.Throws<OwnershipRefusedException>(() =>
            controller.Open(signed, proof, () => throw new InvalidOperationException())).Code);

        var valid = fixture.Grant();
        var foreign = valid with { Scope = fixture.Scope with { FacilityId = Guid.NewGuid() } };
        var rejected = Assert.Throws<OwnershipRefusedException>(() => fixture.Open(controller, foreign, fixture.Transport()));
        Assert.Equal("OWNERSHIP_GRANT_OR_FRESHNESS_INVALID", rejected.Code);
        var adapter = fixture.Transport();
        adapter.Observation = adapter.Observation with { Assurance = PhysicalAssurance.Unverified };
        Assert.Equal("OWNERSHIP_PHYSICAL_EVIDENCE_INVALID", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Open(controller, valid, adapter)).Code);
        Assert.True(adapter.Closed);
    }

    [Fact]
    public void ClockRollbackAndPhysicalReplacementCloseAndHoldTheSession()
    {
        using var fixture = new SyntheticFixture();
        using var anchor = fixture.CreateAnchor();
        var ledger = new OwnershipLedger(Path.Combine(fixture.Directory.FullName, "lease.db"), anchor);
        var grant = fixture.Grant();
        var firstTransport = fixture.Transport();
        using var first = fixture.Open(fixture.Controller(ledger), grant, firstTransport);
        fixture.Clock.Advance(TimeSpan.FromSeconds(4));
        Assert.True(first.Permit(AcquisitionOperation.Receive).Allowed);
        fixture.Clock.MoveWall(TimeSpan.FromSeconds(-1));
        Assert.Equal("OWNERSHIP_CLOCK_UNCERTAIN", first.Permit(AcquisitionOperation.Receive).Reason);
        Assert.True(firstTransport.Closed);
        Assert.Equal("OWNERSHIP_CLOCK_ROLLBACK", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Open(fixture.Controller(ledger), grant, fixture.Transport())).Code);

        fixture.Clock.MoveWall(TimeSpan.FromSeconds(2));
        var secondTransport = fixture.Transport();
        using var second = fixture.Open(fixture.Controller(ledger), grant, secondTransport);
        secondTransport.Observation = secondTransport.Observation with { Fingerprint = new string('f', 64) };
        Assert.Equal("OWNERSHIP_PHYSICAL_EVIDENCE_LOST", second.Permit(AcquisitionOperation.Receive).Reason);
        Assert.True(secondTransport.Closed);
    }

    [Fact]
    public void ARestoredDatabaseCannotLowerProtectedGeneration()
    {
        using var fixture = new SyntheticFixture();
        using var anchor = fixture.CreateAnchor();
        var file = Path.Combine(fixture.Directory.FullName, "lease.db");
        var ledger = new OwnershipLedger(file, anchor);
        var controller = fixture.Controller(ledger);
        var original = fixture.Grant();
        using (fixture.Open(controller, original, fixture.Transport())) { }
        var oldDatabase = File.ReadAllBytes(file);

        using (fixture.Open(controller, fixture.Grant(generation: 2), fixture.Transport())) { }
        Assert.Equal("OWNERSHIP_GENERATION_ROLLBACK", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Open(controller, original, fixture.Transport())).Code);
        File.WriteAllBytes(file, oldDatabase);
        Assert.Equal("OWNERSHIP_CHECKPOINT_ROLLBACK", Assert.Throws<OwnershipRefusedException>(() =>
            fixture.Open(controller, original, fixture.Transport())).Code);
    }

    [Fact]
    public void ExactRenewalCannotResetOwnershipScopeOrReplayAnOlderGeneration()
    {
        using var fixture = new SyntheticFixture();
        using var anchor = fixture.CreateAnchor();
        var file = Path.Combine(fixture.Directory.FullName, "renewal.db");
        var now = fixture.Clock.GetUtcNow();
        var current = new OwnershipLedgerEntry(fixture.Scope, Guid.NewGuid(), 1, new string('1', 64), 1, now, now);
        var renewed = current with { Scope = current.Scope with { GatewayCertificateSha256 = new string('f', 64) },
            Generation = 2, TrustEpoch = 2, GrantSha256 = new string('2', 64) };
        new OwnershipLedger(file, anchor).Record(current);
        Assert.Throws<OwnershipRefusedException>(() => new OwnershipLedger(file, anchor).Record(renewed));

        var permit = new OwnershipCertificateRotation(current.Scope.GatewayCertificateSha256, renewed.Scope.GatewayCertificateSha256);
        var ledger = new OwnershipLedger(file, anchor, permit);
        Assert.Throws<OwnershipRefusedException>(() => ledger.Record(renewed with { Generation = 1 }));
        Assert.Throws<OwnershipRefusedException>(() => ledger.Record(renewed with { TrustEpoch = 1 }));
        Assert.Throws<OwnershipRefusedException>(() => ledger.Record(renewed with { AssignmentId = Guid.NewGuid() }));
        Assert.Throws<OwnershipRefusedException>(() => ledger.Record(renewed with
            { Scope = renewed.Scope with { PhysicalFingerprint = new string('e', 64) } }));
        ledger.Record(renewed);
        Assert.Throws<OwnershipRefusedException>(() => ledger.Record(current));
        ledger.Record(renewed);
        Assert.Equal(2, anchor.Read().Committed.Revision);
    }

    [Fact]
    public void RenewalPreflightChecksFreshnessAndLeavesTheCheckpointUntouched()
    {
        using var fixture = new SyntheticFixture();
        using var anchor = fixture.CreateAnchor();
        var file = Path.Combine(fixture.Directory.FullName, "renewal-preflight.db");
        var current = fixture.Grant();
        using (fixture.Open(fixture.Controller(new OwnershipLedger(file, anchor)), current, fixture.Transport())) { }
        var committed = anchor.Read();
        var renewed = current with { Scope = current.Scope with { GatewayCertificateSha256 = new string('d', 64) },
            Generation = current.Generation + 1, TrustEpoch = current.TrustEpoch + 1, GrantId = Guid.NewGuid() };
        var permit = new OwnershipCertificateRotation(current.Scope.GatewayCertificateSha256, renewed.Scope.GatewayCertificateSha256);
        var controller = new OwnershipController(renewed.Scope, fixture.Directory.FullName, new OwnershipLedger(file, anchor, permit),
            fixture.Authority(OwnershipAuthorityRole.Assignment), fixture.Authority(OwnershipAuthorityRole.Freshness), fixture.Clock);

        var stale = fixture.Authorize(controller, renewed with { TrustEpoch = current.TrustEpoch });
        Assert.Equal("OWNERSHIP_GENERATION_ROLLBACK", Assert.Throws<OwnershipRefusedException>(() =>
            controller.VerifyReplacement(stale.Assignment, stale.Freshness)).Code);
        Assert.Equal(committed, anchor.Read());

        var preflight = fixture.Authorize(controller, renewed);
        controller.VerifyReplacement(preflight.Assignment, preflight.Freshness);
        Assert.Equal(committed, anchor.Read());
        Assert.Equal("OWNERSHIP_FRESH_CHALLENGE_REQUIRED", Assert.Throws<OwnershipRefusedException>(() =>
            controller.Open(preflight.Assignment, preflight.Freshness, fixture.Transport)).Code);
        using (fixture.Open(controller, renewed, fixture.Transport())) { }
        Assert.Equal(committed.Committed.Revision + 1, anchor.Read().Committed.Revision);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AuthenticatedPendingCheckpointRecoversOnlyAnExactCommittedOrRolledBackState(bool committed)
    {
        using var fixture = new SyntheticFixture();
        using var anchor = fixture.CreateAnchor();
        var file = Path.Combine(fixture.Directory.FullName, "lease.db");
        var old = new OwnershipLedgerEntry(fixture.Scope, Guid.NewGuid(), 1, new string('1', 64), 1,
            fixture.Clock.GetUtcNow(), fixture.Clock.GetUtcNow());
        var next = old with { Generation = 2, GrantSha256 = new string('2', 64) };
        new OwnershipLedger(file, anchor).Record(old);

        var fault = new FaultAnchor(anchor, committed);
        Assert.Throws<IOException>(() => new OwnershipLedger(file, fault).Record(next));
        Assert.NotNull(anchor.Read().Pending);
        var normal = new OwnershipLedger(file, anchor);
        if (committed)
        {
            Assert.Equal("OWNERSHIP_GENERATION_ROLLBACK", Assert.Throws<OwnershipRefusedException>(() =>
                normal.Record(old)).Code);
            normal.Record(next);
        }
        else
        {
            normal.Record(old);
            normal.Record(next);
        }
        Assert.Null(anchor.Read().Pending);
        Assert.Equal(2, anchor.Read().Committed.Revision);
    }

    private sealed class FaultAnchor(IOwnershipCheckpointAnchor inner, bool committed) : IOwnershipCheckpointAnchor
    {
        public OwnershipAnchorState Read() => inner.Read();
        public void CompareExchange(OwnershipAnchorState expected, OwnershipAnchorState next)
        {
            if (committed && next.Pending is null)
                throw new IOException("Synthetic failure before sealing the committed checkpoint.");

            inner.CompareExchange(expected, next);
            if (!committed && next.Pending is not null)
                throw new IOException("Synthetic failure before committing the ownership database.");
        }
    }
}
