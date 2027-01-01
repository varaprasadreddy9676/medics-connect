using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Core;
using Xunit;

namespace DeviceConnect.Relay.Tests;

public sealed class RelayInboxTests : IDisposable
{
    private readonly string directory = Directory.CreateTempSubdirectory("dc-relay-test-").FullName;
    private readonly RelayRouteBinding binding = new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
        Guid.NewGuid(), 1);
    private readonly byte[] key = RandomNumberGenerator.GetBytes(32);
    private readonly FixtureClock clock = new();
    private readonly TargetFixture verifier = new();

    [Fact]
    public void CursorAndWholePageAreAtomicAndEarlierExactReplayRetainsHandoffIdentity()
    {
        var first = MakeItem(1);
        var second = MakeItem(2);
        var third = MakeItem(3);
        RelayDurableHandoffV2[] initial;
        using (var inbox = Open())
        {
            Assert.Equal("0", inbox.ReadCursor());
            Assert.Equal(RelayFeedDisposition.CursorGap, Commit(inbox, "0", first, third).Disposition);
            Assert.Equal(RelayFeedDisposition.CursorGap, Commit(inbox, "1", second).Disposition);
            Assert.Equal(RelayFeedDisposition.InvalidPage, Commit(inbox, "0", first, second with { Body = first.Body }).Disposition);
            Assert.Equal(RelayFeedDisposition.InvalidPage, inbox.CommitFeed(binding, "0",
                Serialize(new CanonicalCaptureFeedV2("2.0", [], "0", true)), []).Disposition);
            Assert.Equal(RelayFeedDisposition.CursorGap, inbox.CommitFeed(binding, "0",
                Serialize(new CanonicalCaptureFeedV2("2.0", [first.Event], "2", false)), [first.ToFetched()]).Disposition);
            Assert.Equal("0", inbox.ReadCursor());
            Assert.Empty(inbox.ReadPendingHandoffs());

            var committed = Commit(inbox, "0", first, second);
            Assert.Equal(RelayFeedDisposition.Committed, committed.Disposition);
            Assert.Equal("2", inbox.ReadCursor());
            Assert.Equal(2, committed.Handoffs.Count);
            initial = committed.Handoffs.ToArray();
            Assert.Null(inbox.ClaimNext());
        }

        using var restarted = Open();
        var replay = Commit(restarted, "0", first, second);
        Assert.Equal(RelayFeedDisposition.ExactReplay, replay.Disposition);
        Assert.Equal(initial, replay.Handoffs);
        var conflict = Commit(restarted, "1", second with
        {
            Event = second.Event with { CreatedAtUtc = WireJson.Utc(clock.GetUtcNow().AddMinutes(1)) }
        }, third);
        Assert.Equal(RelayFeedDisposition.IdentityConflict, conflict.Disposition);
        Assert.Equal("2", restarted.ReadCursor());
        Assert.Equal(initial, restarted.ReadPendingHandoffs());

        var extended = Commit(restarted, "1", second, third);
        Assert.Equal(RelayFeedDisposition.Committed, extended.Disposition);
        Assert.Equal("3", restarted.ReadCursor());
        Assert.Equal(initial[1], extended.Handoffs[0]);
        Assert.Equal(3, restarted.ReadPendingHandoffs().Count);
    }

    [Fact]
    public void MatchingDigestDoesNotAuthorizeAnotherResultOrAHeldDecision()
    {
        var fixture = MakeItem(1);
        var capture = JsonSerializer.Deserialize<CanonicalCaptureV2>(fixture.Body, WireJson.Options)!;
        CanonicalCaptureV2[] invalid =
        [
            capture with { ResultId = Guid.NewGuid() },
            capture with { Revision = 2 },
            capture with { Decision = capture.Decision with { Disposition = "HELD" } },
        ];

        using var inbox = Open();
        foreach (var candidate in invalid)
        {
            var body = Serialize(candidate);
            var mismatched = new FixtureItem(fixture.Event with { RepresentationSha256 = WireJson.Sha256(body) }, body);
            Assert.Equal(RelayFeedDisposition.InvalidPage, Commit(inbox, "0", mismatched).Disposition);
            Assert.Equal("0", inbox.ReadCursor());
            Assert.Empty(inbox.ReadPendingHandoffs());
        }

        Assert.Equal(RelayFeedDisposition.Committed, Commit(inbox, "0", fixture).Disposition);
    }

    [Fact]
    public void AuthorizationQuotaAndEncryptedStoragePreventCrossRouteUseOrCursorAdvance()
    {
        var first = MakeItem(1);
        var second = MakeItem(2);
        using (var constrained = Open(maximumBytes: 32_000))
        {
            Assert.Equal(RelayFeedDisposition.ScopeForbidden,
                constrained.CommitFeed(binding with { RelayId = Guid.NewGuid() }, "0", Page("0", first), [first.ToFetched()]).Disposition);
            Assert.Equal(RelayFeedDisposition.InvalidPage, Commit(constrained, "0", first with
            {
                Event = first.Event with { DestinationId = Guid.NewGuid() }
            }).Disposition);
            Assert.Equal(RelayFeedDisposition.InvalidPage, Commit(constrained, "0", first with
            {
                Event = first.Event with { ResourcePath = "https://foreign.invalid/representation" }
            }).Disposition);
            Assert.Equal(RelayFeedDisposition.StorageUnavailable, Commit(constrained, "0", first, second).Disposition);
            Assert.Equal("0", constrained.ReadCursor());
            Assert.Empty(constrained.ReadPendingHandoffs());
            Assert.Equal(RelayFeedDisposition.Committed, Commit(constrained, "0", first).Disposition);
        }
        Assert.Throws<CryptographicException>(() => Open(scope: binding with { TenantId = Guid.NewGuid() }));
        Assert.Throws<CryptographicException>(() => new RelayInbox(FilePath, binding, new byte[32], clock, verifier));
        foreach (var file in Directory.EnumerateFiles(directory))
        {
            var bytes = File.ReadAllBytes(file).AsSpan();
            Assert.Equal(-1, bytes.IndexOf("SYNTHETIC-ORDER-SECRET-LABEL"u8));
            Assert.Equal(-1, bytes.IndexOf(first.Body));
        }
    }

    [Fact]
    public void InspectPendingReturnsScopedAttemptsAndUnacknowledgedTerminalEventsWithoutEvidence()
    {
        var confirmed = MakeItem(1);
        var rejected = MakeItem(2);
        var claimed = MakeItem(3);
        var ready = MakeItem(4);
        using var inbox = Open();
        var handoffs = Commit(inbox, "0", confirmed, rejected, claimed, ready).Handoffs;
        foreach (var handoff in handoffs)
            Assert.True(inbox.ConfirmCloudHandoff(binding, Acceptance(handoff)));

        var confirmedClaim = Assert.IsType<RelaySendClaim>(inbox.ClaimNext());
        Assert.Equal(confirmed.Event.EventId, confirmedClaim.EventId);
        Assert.NotNull(inbox.PrepareSend(confirmedClaim));
        Assert.True(inbox.RecordTransportAccepted(confirmedClaim));
        var confirmedEvidence = Application(confirmed.Event, confirmedClaim);
        var confirmedProof = verifier.Sign(confirmedEvidence);
        Assert.True(inbox.RecordApplicationEvidence(confirmedProof));

        var rejectedClaim = Assert.IsType<RelaySendClaim>(inbox.ClaimNext());
        Assert.Equal(rejected.Event.EventId, rejectedClaim.EventId);
        Assert.NotNull(inbox.PrepareSend(rejectedClaim));
        Assert.True(inbox.RecordTransportAccepted(rejectedClaim));
        var rejectedEvidence = Application(rejected.Event, rejectedClaim) with { Outcome = "APPLICATION_REJECTED" };
        var rejectedProof = verifier.Sign(rejectedEvidence);
        Assert.True(inbox.RecordApplicationEvidence(rejectedProof));

        var activeClaim = Assert.IsType<RelaySendClaim>(inbox.ClaimNext());
        Assert.Equal(claimed.Event.EventId, activeClaim.EventId);
        var currentCursor = inbox.ReadCursor();

        var inspection = RelayInbox.InspectPending(FilePath, binding, key);
        Assert.Equal(currentCursor, inbox.ReadCursor());
        Assert.Equal("4", inspection.NextCursor);
        Assert.False(inspection.HasMore);
        Assert.Collection(inspection.Items,
            item =>
            {
                Assert.Equal(confirmed.Event.EventId, item.EventId);
                Assert.Equal(confirmed.Event.ResultId, item.ResultId);
                Assert.Equal(confirmed.Event.Revision, item.Revision);
                Assert.Equal(RelayEventState.ApplicationConfirmed, item.State);
                Assert.Equal(handoffs[0].HandoffId, item.HandoffId);
                Assert.Equal(confirmedClaim.AttemptId, item.AttemptId);
                Assert.Equal(confirmed.Event.RepresentationSha256, item.RepresentationSha256);
                Assert.Equal(confirmedEvidence.ApplicationReceiptId, item.ApplicationReceiptId);
                Assert.Equal(WireJson.Sha256(confirmedProof), item.ApplicationEvidenceSha256);
                Assert.Equal("1", item.Cursor);
                Assert.True(item.AwaitingCloudAcknowledgement);
            },
            item =>
            {
                Assert.Equal(rejected.Event.EventId, item.EventId);
                Assert.Equal(RelayEventState.ApplicationRejected, item.State);
                Assert.Equal(handoffs[1].HandoffId, item.HandoffId);
                Assert.Equal(rejectedClaim.AttemptId, item.AttemptId);
                Assert.Equal(rejectedEvidence.ApplicationReceiptId, item.ApplicationReceiptId);
                Assert.Equal(WireJson.Sha256(rejectedProof), item.ApplicationEvidenceSha256);
                Assert.Equal("2", item.Cursor);
                Assert.True(item.AwaitingCloudAcknowledgement);
            },
            item =>
            {
                Assert.Equal(claimed.Event.EventId, item.EventId);
                Assert.Equal(RelayEventState.Claimed, item.State);
                Assert.Equal(handoffs[2].HandoffId, item.HandoffId);
                Assert.Equal(activeClaim.AttemptId, item.AttemptId);
                Assert.Equal("3", item.Cursor);
                Assert.False(item.AwaitingCloudAcknowledgement);
            },
            item =>
            {
                Assert.Equal(ready.Event.EventId, item.EventId);
                Assert.Equal(RelayEventState.Ready, item.State);
                Assert.Equal(handoffs[3].HandoffId, item.HandoffId);
                Assert.Null(item.AttemptId);
                Assert.Equal("4", item.Cursor);
                Assert.False(item.AwaitingCloudAcknowledgement);
            });

        foreach (var notice in inbox.ReadPendingApplicationNotices())
            Assert.True(inbox.ConfirmCloudApplicationNotice(new("2.0", binding, notice.Evidence.EventId,
                notice.Evidence.ApplicationReceiptId, Guid.NewGuid(), notice.AuthenticatedEvidenceSha256,
                WireJson.Utc(clock.GetUtcNow()))));
        var acknowledged = RelayInbox.InspectPending(FilePath, binding, key);
        Assert.Equal([claimed.Event.EventId, ready.Event.EventId], acknowledged.Items.Select(item => item.EventId));
        Assert.All(acknowledged.Items, item => Assert.False(item.AwaitingCloudAcknowledgement));
        var later = RelayInbox.InspectPending(FilePath, binding, key, "2");
        Assert.Equal([claimed.Event.EventId, ready.Event.EventId], later.Items.Select(item => item.EventId));
        Assert.Equal("4", later.NextCursor);
    }

    [Fact]
    public void InspectPendingRejectsWrongScopeOrKeyAndDoesNotCreateMissingDatabase()
    {
        var item = MakeItem(1);
        using (var inbox = Open())
            Assert.Equal(RelayFeedDisposition.Committed, Commit(inbox, "0", item).Disposition);

        Assert.Throws<CryptographicException>(() => RelayInbox.InspectPending(FilePath,
            binding with { RouteId = Guid.NewGuid() }, key));
        Assert.Throws<CryptographicException>(() => RelayInbox.InspectPending(FilePath, binding, new byte[32]));

        var missingPath = Path.Combine(directory, "missing.sqlite");
        Assert.Throws<FileNotFoundException>(() => RelayInbox.InspectPending(missingPath, binding, key));
        Assert.False(File.Exists(missingPath));
    }

    [Fact]
    public void BackupSnapshotPreservesCursorAndAttemptAndRefusesWrongKeyOrExistingDestination()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;
        var first = MakeItem(1);
        var second = MakeItem(2);
        RelaySendClaim claim;
        using (var inbox = Open())
        {
            var handoffs = Commit(inbox, "0", first, second).Handoffs;
            Assert.True(inbox.ConfirmCloudHandoff(binding, Acceptance(handoffs[0])));
            Assert.True(inbox.ConfirmCloudHandoff(binding, Acceptance(handoffs[1])));
            claim = Assert.IsType<RelaySendClaim>(inbox.ClaimNext());
            Assert.Equal(first.Event.EventId, claim.EventId);
            Assert.Equal(0, Assert.IsType<RelayEventStatus>(inbox.ReadStatus(claim.EventId)).Attempts);
            Assert.NotNull(inbox.PrepareSend(claim));
        }

        var backupPath = Path.Combine(directory, "backup.sqlite");
        RelayInbox.BackupSnapshot(FilePath, backupPath, binding, key);
        var pending = RelayInbox.InspectPending(backupPath, binding, key);
        Assert.Equal("2", pending.JournalCursor);
        Assert.Equal(claim.AttemptId, Assert.Single(pending.Items, item => item.EventId == claim.EventId).AttemptId);
        Assert.Equal(2, pending.Items.Length);
        using (var backup = OpenPath(backupPath))
        {
            Assert.Equal("2", backup.ReadCursor());
            var status = Assert.IsType<RelayEventStatus>(backup.ReadStatus(claim.EventId));
            Assert.Equal(RelayEventState.SendIntentRecorded, status.State);
            Assert.Equal(1, status.Attempts);
            Assert.Null(backup.PrepareSend(claim));
        }

        var wrongKeyPath = Path.Combine(directory, "wrong-key.sqlite");
        Assert.Throws<CryptographicException>(() => RelayInbox.BackupSnapshot(FilePath, wrongKeyPath, binding,
            RandomNumberGenerator.GetBytes(32)));
        Assert.False(File.Exists(wrongKeyPath));

        var existingPath = Path.Combine(directory, "existing.sqlite");
        var originalBytes = "preserve existing destination"u8.ToArray();
        File.WriteAllBytes(existingPath, originalBytes);
        Assert.Throws<IOException>(() => RelayInbox.BackupSnapshot(FilePath, existingPath, binding, key));
        Assert.Equal(originalBytes, File.ReadAllBytes(existingPath));

        var staleWalPath = Path.Combine(directory, "stale.sqlite");
        File.WriteAllBytes(staleWalPath + "-wal", originalBytes);
        Assert.Throws<IOException>(() => RelayInbox.BackupSnapshot(FilePath, staleWalPath, binding, key));
        Assert.False(File.Exists(staleWalPath));
        Assert.Equal(originalBytes, File.ReadAllBytes(staleWalPath + "-wal"));
    }

    [Fact]
    public void ExactlyOnePermitCanStartSendAndCrashAfterIntentDoesNotResend()
    {
        var item = MakeItem(1);
        var independent = MakeItem(2);
        RelaySendClaim replacedClaim;
        using (var firstProcess = Open())
        {
            var page = Commit(firstProcess, "0", item, independent);
            var received = page.Handoffs[0];
            var cloud = Acceptance(received);
            Assert.False(firstProcess.ConfirmCloudHandoff(binding with { Version = 2 }, cloud));
            Assert.False(firstProcess.ConfirmCloudHandoff(binding, cloud with { HandoffId = Guid.NewGuid() }));
            Assert.True(firstProcess.ConfirmCloudHandoff(binding, cloud));
            Assert.True(firstProcess.ConfirmCloudHandoff(binding, cloud));
            Assert.False(firstProcess.ConfirmCloudHandoff(binding, cloud with
            {
                RecordedAtUtc = WireJson.Utc(clock.GetUtcNow().AddSeconds(1))
            }));
            var claim = Assert.IsType<RelaySendClaim>(firstProcess.ClaimNext(TimeSpan.FromSeconds(2)));
            Assert.Null(firstProcess.ClaimNext());
            clock.Advance(TimeSpan.FromSeconds(3));
            Assert.Null(firstProcess.PrepareSend(claim));
            firstProcess.RecoverExpiredClaims();
            clock.Advance(TimeSpan.FromSeconds(3));
            replacedClaim = Assert.IsType<RelaySendClaim>(firstProcess.ClaimNext(TimeSpan.FromSeconds(2)));
            Assert.Equal(claim.IdempotencyKey, replacedClaim.IdempotencyKey);
            Assert.NotEqual(claim.AttemptId, replacedClaim.AttemptId);
            var send = Assert.IsType<RelaySendIntent>(firstProcess.PrepareSend(replacedClaim));
            Assert.Equal(item.Body, send.Representation);
            Assert.Equal(received.EventSha256, WireJson.Sha256(send.OriginalEventJson));
            Assert.Null(firstProcess.PrepareSend(replacedClaim));
            Assert.False(firstProcess.ReleaseUnsent(replacedClaim));
            Assert.True(firstProcess.ConfirmCloudHandoff(binding, Acceptance(page.Handoffs[1])));
        }

        using var reopened = Open();
        clock.Advance(TimeSpan.FromSeconds(3));
        reopened.RecoverExpiredClaims();
        Assert.Equal(RelayEventState.Uncertain, reopened.ReadStatus(item.Event.EventId)?.State);
        Assert.False(reopened.RecordTransportAccepted(replacedClaim));
        Assert.Equal(replacedClaim.AttemptId, Assert.Single(reopened.ReadReconciliationWork()).PriorAttempt.AttemptId);
        var next = Assert.IsType<RelaySendClaim>(reopened.ClaimNext());
        Assert.Equal(independent.Event.EventId, next.EventId);
        Assert.Null(reopened.ClaimNext());
    }

    [Fact]
    public void TransportAcceptanceNeverProducesApplicationReceiptAndVerifiedEvidenceResolvesUncertainty()
    {
        var item = MakeItem(1);
        using var inbox = Open();
        var local = Assert.Single(Commit(inbox, "0", item).Handoffs);
        Assert.True(inbox.ConfirmCloudHandoff(binding, Acceptance(local)));
        var claim = Assert.IsType<RelaySendClaim>(inbox.ClaimNext());
        Assert.NotNull(inbox.PrepareSend(claim));
        Assert.True(inbox.RecordTransportAccepted(claim));
        Assert.Equal(RelayEventState.TransportAccepted, inbox.ReadStatus(claim.EventId)?.State);
        Assert.Empty(inbox.ReadPendingApplicationNotices());
        Assert.True(inbox.RecordUncertain(claim));
        Assert.Null(inbox.ClaimNext());

        Assert.False(inbox.RecordApplicationEvidence("untrusted-target-response"u8));
        var wrongRoute = Application(item.Event, claim) with { Binding = binding with { RouteId = Guid.NewGuid() } };
        Assert.False(inbox.RecordApplicationEvidence(verifier.Sign(wrongRoute)));
        var wrongRevision = Application(item.Event, claim) with { Revision = 2 };
        Assert.False(inbox.RecordApplicationEvidence(verifier.Sign(wrongRevision)));
        var evidence = Application(item.Event, claim);
        var exact = verifier.Sign(evidence);
        Assert.True(inbox.RecordApplicationEvidence(exact));
        Assert.True(inbox.RecordApplicationEvidence(exact));
        Assert.False(inbox.RecordApplicationEvidence(verifier.Sign(evidence with { ExternalCommitRef = "mutated" })));
        Assert.Equal(RelayEventState.ApplicationConfirmed, inbox.ReadStatus(claim.EventId)?.State);
        Assert.Equal(exact, Assert.Single(inbox.ReadPendingApplicationNotices()).ExactAuthenticatedEvidence);

        using var restarted = Open();
        var notice = Assert.Single(restarted.ReadPendingApplicationNotices());
        Assert.Equal(evidence, notice.Evidence);
        var cloud = new RelayCloudApplicationAcceptanceV2("2.0", binding, claim.EventId, evidence.ApplicationReceiptId,
            Guid.NewGuid(), notice.AuthenticatedEvidenceSha256, WireJson.Utc(clock.GetUtcNow()));
        Assert.False(restarted.ConfirmCloudApplicationNotice(cloud with { ApplicationReceiptId = Guid.NewGuid() }));
        Assert.True(restarted.ConfirmCloudApplicationNotice(cloud));
        Assert.True(restarted.ConfirmCloudApplicationNotice(cloud));
        Assert.Empty(restarted.ReadPendingApplicationNotices());
        Assert.Null(restarted.ClaimNext());
    }

    [Fact]
    public void CorrectionHasExactPredecessorAndWaitsForCloudApplicationConfirmationAfterRestart()
    {
        var original = MakeItem(1);
        using var inbox = Open();
        var originalHandoff = Assert.Single(Commit(inbox, "0", original).Handoffs);
        Assert.True(inbox.ConfirmCloudHandoff(binding, Acceptance(originalHandoff)));
        var originalClaim = Assert.IsType<RelaySendClaim>(inbox.ClaimNext());
        Assert.NotNull(inbox.PrepareSend(originalClaim));
        Assert.True(inbox.RecordTransportAccepted(originalClaim));
        Assert.True(inbox.RecordUncertain(originalClaim));

        var acceptedApplication = Application(original.Event, originalClaim);
        var evidence = verifier.Sign(acceptedApplication);
        var evidenceDigest = WireJson.Sha256(evidence);
        var acceptanceId = Guid.NewGuid();
        var lineage = new CanonicalCaptureCorrectionV2(Guid.NewGuid(), WireJson.Sha256("assertion"u8),
            binding.RouteId, binding.DestinationId, original.Event.EventId, original.Event.ResultId, 1,
            original.Event.RepresentationSha256, originalHandoff.HandoffId, acceptedApplication.ApplicationReceiptId,
            acceptanceId, evidenceDigest);
        var source = JsonSerializer.Deserialize<CanonicalCaptureV2>(original.Body, WireJson.Options)!;
        var correction = source with
        {
            Revision = 2,
            Source = source.Source with { RawId = Guid.NewGuid(), Status = "CORRECTED" },
            Decision = source.Decision with { Disposition = CanonicalCaptureEventV2.CorrectedDisposition },
            Correction = lineage
        };
        var nextBody = Serialize(correction);
        var next = original.Event with
        {
            Cursor = "2", EventId = Guid.NewGuid(), Revision = 2,
            EventType = CanonicalCaptureEventV2.CorrectedEventType,
            ResourcePath = CanonicalCaptureEventV2.PathFor(source.ResultId, 2), RepresentationSha256 = WireJson.Sha256(nextBody)
        };
        var wrongBody = Serialize(correction with { Correction = lineage with { PredecessorHandoffId = Guid.NewGuid() } });
        Assert.Equal(RelayFeedDisposition.IdentityConflict, Commit(inbox, "1",
            new FixtureItem(next with { RepresentationSha256 = WireJson.Sha256(wrongBody) }, wrongBody)).Disposition);
        var following = Assert.Single(Commit(inbox, "1", new FixtureItem(next, nextBody)).Handoffs);
        Assert.True(inbox.ConfirmCloudHandoff(binding, Acceptance(following)));
        Assert.Null(inbox.ClaimNext());
        Assert.True(inbox.RecordApplicationEvidence(evidence));
        Assert.Null(inbox.ClaimNext());

        using var restarted = Open();
        Assert.Null(restarted.ClaimNext());
        var cloudProof = new RelayCloudApplicationAcceptanceV2("2.0", binding, original.Event.EventId,
            acceptedApplication.ApplicationReceiptId, acceptanceId, evidenceDigest, WireJson.Utc(clock.GetUtcNow()));
        Assert.True(restarted.ConfirmCloudApplicationNotice(cloudProof));
        var correctionClaim = Assert.IsType<RelaySendClaim>(restarted.ClaimNext());
        Assert.Equal(next.EventId, correctionClaim.EventId);
        var intent = Assert.IsType<RelaySendIntent>(restarted.PrepareSend(correctionClaim));
        Assert.Equal(nextBody, intent.Representation);
    }

    [Fact]
    public void PreflightRefusalsLeaveTargetAttemptBudgetAvailable()
    {
        var item = MakeItem(1);
        using var inbox = Open();
        var handoff = Assert.Single(Commit(inbox, "0", item).Handoffs);
        Assert.True(inbox.ConfirmCloudHandoff(binding, Acceptance(handoff)));

        for (var index = 0; index < 12; index++)
        {
            var unused = Assert.IsType<RelaySendClaim>(inbox.ClaimNext());
            Assert.True(inbox.ReleaseUnsent(unused));
            Assert.Equal(0, inbox.ReadStatus(item.Event.EventId)?.Attempts);
            Assert.Equal(RelayQueueState.Pending, inbox.ReadQueueState());
            clock.Advance(TimeSpan.FromSeconds(3));
        }

        var claim = Assert.IsType<RelaySendClaim>(inbox.ClaimNext());
        Assert.NotNull(inbox.PrepareSend(claim));
        Assert.Equal(1, inbox.ReadStatus(item.Event.EventId)?.Attempts);
    }

    [Fact]
    public void OverdueApplicationReceiptRemainsReconcileOnlyAndCanSettleWithExactEvidence()
    {
        var item = MakeItem(1);
        using var inbox = Open();
        var handoff = Assert.Single(Commit(inbox, "0", item).Handoffs);
        Assert.True(inbox.ConfirmCloudHandoff(binding, Acceptance(handoff)));
        var claim = Assert.IsType<RelaySendClaim>(inbox.ClaimNext());
        Assert.NotNull(inbox.PrepareSend(claim));
        Assert.True(inbox.RecordTransportAccepted(claim));
        Assert.Equal(RelayQueueState.AwaitingApplication, inbox.ReadQueueState());

        clock.Advance(TimeSpan.FromMinutes(15).Add(TimeSpan.FromSeconds(1)));
        inbox.RecoverExpiredClaims();
        Assert.Equal(RelayQueueState.ReconciliationRequired, inbox.ReadQueueState());
        Assert.Equal("APPLICATION_RECEIPT_OVERDUE", inbox.ReadStatus(claim.EventId)?.ReasonCode);
        Assert.Null(inbox.ClaimNext());
        var receipt = Application(item.Event, claim);
        Assert.True(inbox.RecordApplicationEvidence(verifier.Sign(receipt)));
        Assert.Equal(RelayQueueState.Pending, inbox.ReadQueueState());
        var notice = Assert.Single(inbox.ReadPendingApplicationNotices());
        Assert.True(inbox.ConfirmCloudApplicationNotice(new("2.0", binding, claim.EventId,
            receipt.ApplicationReceiptId, Guid.NewGuid(), notice.AuthenticatedEvidenceSha256, WireJson.Utc(clock.GetUtcNow()))));
        Assert.Equal(RelayQueueState.Settled, inbox.ReadQueueState());
    }

    private RelayApplicationEvidenceV2 Application(CanonicalCaptureEventV2 item, RelaySendClaim claim) =>
        new("2.0", binding, item.EventId, item.ResultId, item.Revision, claim.AttemptId, claim.IdempotencyKey,
            Guid.NewGuid(), "APPLICATION_CONFIRMED", "synthetic:durable-receiving-db", WireJson.Utc(clock.GetUtcNow()),
            item.RepresentationSha256);

    private RelayCloudHandoffAcceptanceV2 Acceptance(RelayDurableHandoffV2 received) =>
        new("2.0", "RELAY_ACCEPTED", received.HandoffId, received.EventId, WireJson.Utc(clock.GetUtcNow()));

    private FixtureItem MakeItem(int cursor)
    {
        var id = Guid.NewGuid();
        var now = WireJson.Utc(clock.GetUtcNow());
        var digest = WireJson.Sha256("fixture"u8);
        var item = new CanonicalCaptureV2("2.0", id, 1, "SYNTHETIC_CAPTURE",
            new(Guid.NewGuid(), Guid.NewGuid(), 1, "1", digest,
                new("urn:synthetic:issuer", "ORDER", "SYNTHETIC-ORDER-SECRET-LABEL"), null),
            new("REFERENCE_CAPTURE", [ CanonicalCaptureObservationV2.ReferenceDecimal(1, "R", "RIGHT", "15.0"),
                CanonicalCaptureObservationV2.ReferenceDecimal(2, "L", "LEFT", "16.00") ]),
            new(Guid.NewGuid(), Guid.NewGuid(), "FIXTURE-01", "FINAL", "UNSOLICITED", null, Guid.NewGuid(),
                Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "1", "1", digest, digest, Guid.NewGuid(), "2.0.0",
                digest, digest, "2.0.0", digest, new("UNAVAILABLE", null, null), now, now),
            new("TECHNICALLY_ELIGIBLE", Guid.NewGuid(), digest, Guid.NewGuid(), 1, Guid.NewGuid(), "FIXTURE_APPROVED", now));
        var raw = Serialize(item);
        var feedEvent = new CanonicalCaptureEventV2("2.0", Guid.NewGuid(), binding.DestinationId,
            cursor.ToString(CultureInfo.InvariantCulture), "CAPTURE_RESULT_ELIGIBLE", id, 1, WireJson.Sha256(raw),
            $"/api/v2/results/{id:D}/revisions/1", now);
        return new FixtureItem(feedEvent, raw);
    }

    private RelayInbox Open(long maximumBytes = 104_857_600, RelayRouteBinding? scope = null) =>
        new(FilePath, scope ?? binding, key, clock, verifier, maximumBytes: maximumBytes, minimumFreeBytes: 0);

    private RelayInbox OpenPath(string path) => new(path, binding, key, clock, verifier,
        maximumBytes: 104_857_600, minimumFreeBytes: 0);

    private string FilePath => Path.Combine(directory, "relay.sqlite");

    private RelayFeedCommit Commit(RelayInbox inbox, string cursor, params FixtureItem[] items) =>
        inbox.CommitFeed(binding, cursor, Page(cursor, items), items.Select(e => e.ToFetched()).ToArray());

    private static byte[] Page(string after, params FixtureItem[] items) => Serialize(new CanonicalCaptureFeedV2("2.0",
        items.Select(e => e.Event).ToArray(), items.LastOrDefault()?.Event.Cursor ?? after, false));

    private static byte[] Serialize<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, WireJson.Options);

    public void Dispose() => Directory.Delete(directory, recursive: true);

    private sealed record FixtureItem(CanonicalCaptureEventV2 Event, byte[] Body)
    {
        internal RelayFetchedRevision ToFetched() => new(Event.EventId, Body);
    }

    private sealed class FixtureClock : TimeProvider
    {
        private DateTimeOffset now = new(2027, 1, 1, 12, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => now;
        internal void Advance(TimeSpan step) => now += step;
    }

    private sealed class TargetFixture : IRelayApplicationEvidenceVerifier
    {
        private readonly byte[] secret = RandomNumberGenerator.GetBytes(32);

        internal byte[] Sign(RelayApplicationEvidenceV2 receipt)
        {
            var body = Serialize(receipt);
            return [.. HMACSHA256.HashData(secret, body), .. body];
        }

        public RelayApplicationEvidenceV2? Verify(RelayRouteBinding binding, ReadOnlyMemory<byte> exactEvidence)
        {
            if (exactEvidence.Length < 33)
                return null;
            return CryptographicOperations.FixedTimeEquals(exactEvidence.Span[..32], HMACSHA256.HashData(secret, exactEvidence.Span[32..]))
                ? JsonSerializer.Deserialize<RelayApplicationEvidenceV2>(exactEvidence.Span[32..], WireJson.Options) : null;
        }
    }
}
