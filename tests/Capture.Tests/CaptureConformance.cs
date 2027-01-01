using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Capture;
using DeviceConnect.Edge.Core;
using DeviceConnect.Simulator;
using Xunit;

namespace DeviceConnect.Tests;

public sealed class CaptureConformance : IDisposable
{
    private readonly string directory = Directory.CreateTempSubdirectory("dc-capture-").FullName;
    private readonly byte[] journalKey = RandomNumberGenerator.GetBytes(32);
    private readonly Guid sessionId = Guid.NewGuid();
    private readonly LaneIdentity lane = new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1, Guid.NewGuid(),
        WireJson.Sha256("capture-profile"u8));

    [Fact]
    public async Task ExactOriginalEvidenceIsDurableBeforeAckAndExecutionDoesNotRepeat()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var cancellation = timeout.Token;
        var simulator = CreateSimulator();
        var command = CreateCommand();
        var unassociated = new ReferenceUnsolicitedFixture("UNSOLICITED-001", command.ContextId, Guid.NewGuid(),
            command.ContextVersion, command.CorrelationSha256, "FINAL", "15.0", "16.00");
        await using var wire = await Loopback.OpenAsync(simulator, unassociated, cancellation);
        var session = new SyntheticCaptureSession(wire.Stream, lane.DeviceId, sessionId, TimeProvider.System);
        await session.VerifyPeerAsync(() => true, cancellation);

        Guid executingEvent = default;
        Guid[] acked;
        CaptureEvidenceReceiptV2 receipt;
        string receiptCheckpoint;
        using (var journal = OpenJournal())
        {
            var acknowledgements = new List<Guid>();
            var capacityBefore = journal.GetStatus().AvailableSpoolBytes;
            long capacityWhileReserved = 0;
            bool PermitAck(Guid rawId)
            {
                var committed = Assert.IsType<PendingCaptureEvidence>(journal.ReadPending());
                Assert.Equal(rawId, Guid.Parse(committed.Evidence.RawId));
                acknowledgements.Add(rawId);
                return true;
            }

            var capture = await session.AcquireAsync(command, journal, () => true, () => true, PermitAck, (eventId, _) =>
            {
                var intent = Assert.Single(journal.ReadUnfinishedExecutions());
                Assert.Equal(eventId, intent.ExecutingEventId);
                Assert.Equal(command.CommandId, intent.CommandId);
                Assert.Equal(0, simulator.Executions);
                executingEvent = eventId;
                capacityWhileReserved = journal.GetStatus().AvailableSpoolBytes;
                Assert.True(capacityWhileReserved < capacityBefore);
                return Task.FromResult<int?>(4);
            }, cancellation);
            Assert.Equal(CaptureExecutionDisposition.Durable, capture.State);
            Assert.True(journal.GetStatus().AvailableSpoolBytes > capacityWhileReserved);
            var pending = Assert.IsType<PendingCaptureEvidence>(capture.Pending);
            Assert.Equal("1", pending.Evidence.Sequence);
            Assert.Equal(new CaptureJournalAttention(1, 0, 1), journal.GetStatus().CaptureAttention);
            var (bytes, frame) = pending.Evidence.Decode(command.CommandId);
            Assert.Equal(command.IssuanceId, frame.IssuanceId);
            Assert.Equal(command.CorrelationSha256, frame.CorrelationSha256);
            Assert.Equal(bytes, frame.Encode());
            Assert.Throws<WireException>(() => (pending.Evidence with { ContextVersion = 2 }).Decode(command.CommandId));
            Assert.Throws<WireException>(() => pending.Evidence.Decode(Guid.NewGuid()));
            Assert.Throws<WireException>(() => ReferenceCaptureFrameV2.Parse("DC1|MID=OLD|R=15.0|L=16.00\n"u8));

            var duplicate = await session.AcquireAsync(command, journal, () => true, () => true, PermitAck,
                (_, _) => throw new InvalidOperationException("A durable capture must not reexecute"), cancellation);
            Assert.Equal(CaptureExecutionDisposition.AlreadyDurable, duplicate.State);
            Assert.Equal(pending, duplicate.Pending);
            Assert.Equal(1, simulator.Executions);
            acked = acknowledgements.ToArray();

            var pendingCheckpoint = journal.CaptureCheckpointSha256(cancellation);
            receipt = MakeReceipt(pending);
            Assert.False(journal.RecordReceipt(receipt with { Sequence = "2" }));
            Assert.True(journal.RecordReceipt(receipt));
            receiptCheckpoint = journal.CaptureCheckpointSha256(cancellation);
            Assert.True(WireJson.IsDigest(receiptCheckpoint));
            Assert.NotEqual(pendingCheckpoint, receiptCheckpoint);
        }

        Assert.Single(acked);
        using var reopened = OpenJournal();
        Assert.Null(reopened.ReadPending());
        var recovery = Assert.Single(reopened.ReadUnfinishedExecutions());
        Assert.True(recovery.HasDurableReceipt);
        Assert.Equal(4, recovery.CloudExecutionVersion);
        Assert.Equal(executingEvent, recovery.ExecutingEventId);
        Assert.True(reopened.RecordReceipt(receipt));
        Assert.Equal(receiptCheckpoint, reopened.CaptureCheckpointSha256(cancellation));
        Assert.True(reopened.RecordCompletion(command.CommandId));
        Assert.NotEqual(receiptCheckpoint, reopened.CaptureCheckpointSha256(cancellation));
        Assert.Empty(reopened.ReadUnfinishedExecutions());
        Assert.Equal(new CaptureJournalAttention(0, 0, 1), reopened.GetStatus().CaptureAttention);
    }

    [Fact]
    public async Task LostExecutionConfirmationNeverTriggersDeviceAndRetainsExactEventForRecovery()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var cancellation = timeout.Token;
        var simulator = CreateSimulator();
        await using var wire = await Loopback.OpenAsync(simulator, null, cancellation);
        var session = new SyntheticCaptureSession(wire.Stream, lane.DeviceId, sessionId, TimeProvider.System);
        await session.VerifyPeerAsync(() => true, cancellation);
        var command = CreateCommand();
        Guid executingEvent = default;

        using (var journal = OpenJournal())
        {
            var capture = await session.AcquireAsync(command, journal, () => true, () => true, _ => false, (id, _) =>
            {
                executingEvent = id;
                return Task.FromResult<int?>(null);
            }, cancellation);
            Assert.Equal(CaptureExecutionDisposition.Uncertain, capture.State);
            Assert.Null(journal.ReadPending());
        }

        using var reopened = OpenJournal();
        var intent = Assert.Single(reopened.ReadUnfinishedExecutions());
        Assert.Equal(sessionId, intent.DeviceSessionId);
        Assert.Equal(executingEvent, intent.ExecutingEventId);
        Assert.Null(intent.CloudExecutionVersion);
        Assert.True(reopened.ConfirmExecuting(command.CommandId, 4));
        Assert.False(reopened.ConfirmExecuting(command.CommandId, 5));
        Assert.False(reopened.RecordExpiredBeforeExecution(command.CommandId));
        var replay = await session.AcquireAsync(command, reopened, () => true, () => true, _ => false,
            (_, _) => throw new InvalidOperationException("An unresolved intent must not reexecute"), cancellation);
        Assert.Equal(CaptureExecutionDisposition.Uncertain, replay.State);
        Assert.Equal(0, simulator.Executions);
        var reservedCapacity = reopened.GetStatus().AvailableSpoolBytes;
        Assert.True(reopened.RecordUncertain(command.CommandId));
        var releasedCapacity = reopened.GetStatus().AvailableSpoolBytes;
        Assert.True(releasedCapacity > reservedCapacity);
        Assert.True(reopened.RecordUncertain(command.CommandId));
        Assert.Equal(releasedCapacity, reopened.GetStatus().AvailableSpoolBytes);
        Assert.Equal(new CaptureJournalAttention(0, 1, 0), reopened.GetStatus().CaptureAttention);
        Assert.Equal(0, reopened.GetStatus().PendingCount);
    }

    [Fact]
    public async Task RefusedExecutionExpiresAfterReopenAndCannotBeRetried()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = timeout.Token;
        var simulator = CreateSimulator();
        var command = CreateCommand();
        await using var wire = await Loopback.OpenAsync(simulator, null, ct);
        var session = new SyntheticCaptureSession(wire.Stream, lane.DeviceId, sessionId, TimeProvider.System);
        await session.VerifyPeerAsync(() => true, ct);
        using (var journal = OpenJournal())
        {
            var result = await session.AcquireAsync(command, journal, () => true, () => true, _ => false,
                (_, _) => Task.FromResult<int?>(null), ct);
            Assert.Equal(CaptureExecutionDisposition.Uncertain, result.State);
            Assert.True(journal.HasUnsettledWork());
        }

        using var reopened = OpenJournal();
        var reserved = reopened.GetStatus().AvailableSpoolBytes;
        Assert.True(reopened.RecordExpiredBeforeExecution(command.CommandId));
        var released = reopened.GetStatus().AvailableSpoolBytes;
        Assert.True(released > reserved);
        Assert.True(reopened.RecordExpiredBeforeExecution(command.CommandId));
        Assert.Equal(released, reopened.GetStatus().AvailableSpoolBytes);
        Assert.False(reopened.HasUnsettledWork());
        Assert.False(reopened.ConfirmExecuting(command.CommandId, 4));
        var repeated = await session.AcquireAsync(command, reopened, () => true, () => true, _ => false,
            (_, _) => throw new InvalidOperationException("The expired command must never contact the execution authority."), ct);
        Assert.Equal("CAPTURE_COMMAND_EXPIRED", repeated.Code);
        Assert.Equal(0, simulator.Executions);
    }

    [Fact]
    public async Task ReservationRefusesCommandsBeforeTheDeviceRunsWhenOnlyTheIntentCanFit()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = timeout.Token;
        var simulator = CreateSimulator();
        await using var wire = await Loopback.OpenAsync(simulator, null, ct);
        var session = new SyntheticCaptureSession(wire.Stream, lane.DeviceId, sessionId, TimeProvider.System);
        await session.VerifyPeerAsync(() => true, ct);
        using var journal = new SyntheticCaptureJournal(JournalPath, lane, journalKey, maxStoredBytes: 3_000, minimumFreeBytes: 0);
        var result = await session.AcquireAsync(CreateCommand(), journal, () => true, () => true,
            _ => throw new InvalidOperationException("Storage refusal must never send an acknowledgment."),
            (_, _) => throw new InvalidOperationException("Storage refusal must occur before execution is authorized."), ct);
        Assert.Equal(CaptureExecutionDisposition.Held, result.State);
        Assert.Equal("CAPTURE_JOURNAL_STORAGE_UNAVAILABLE", result.Code);
        Assert.Empty(journal.ReadUnfinishedExecutions());
        Assert.Equal(3_000, journal.GetStatus().AvailableSpoolBytes);
        Assert.Equal(0, simulator.Executions);
    }

    [Fact]
    public async Task RecoveryPagesReachLaterIntentsWhileOldUnverifiedRowsStayDurable()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = timeout.Token;
        var simulator = CreateSimulator();
        await using var wire = await Loopback.OpenAsync(simulator, null, ct);
        var session = new SyntheticCaptureSession(wire.Stream, lane.DeviceId, sessionId, TimeProvider.System);
        await session.VerifyPeerAsync(() => true, ct);
        using (var journal = OpenJournal())
        {
            for (var index = 0; index < 10; index++)
            {
                var result = await session.AcquireAsync(CreateCommand(), journal, () => true, () => true, _ => false,
                    (_, _) => Task.FromResult<int?>(null), ct);
                Assert.Equal(CaptureExecutionDisposition.Uncertain, result.State);
            }
        }

        using var reopened = OpenJournal();
        var original = reopened.ReadUnfinishedExecutions();
        Assert.Equal(10, original.Count);
        Assert.Empty(reopened.ReadExecutionRecoveryPage(sessionId, null).Executions);
        var currentSession = Guid.NewGuid();
        var first = reopened.ReadExecutionRecoveryPage(currentSession, null);
        Assert.Equal(original.Take(8), first.Executions);
        var cursor = Assert.IsType<CaptureExecutionCursor>(first.Next);

        // A row before the cursor can settle, without moving later rows to an earlier page.
        Assert.True(reopened.ConfirmExecuting(original[0].CommandId, 4));
        Assert.True(reopened.RecordUncertain(original[0].CommandId));
        var next = reopened.ReadExecutionRecoveryPage(currentSession, cursor);
        Assert.Equal(original.Skip(8), next.Executions);
        Assert.Null(next.Next);
        Assert.True(reopened.ConfirmExecuting(next.Executions[0].CommandId, 4));
        var ready = Assert.Single(reopened.ReadExecutionRecoveryPage(sessionId, null).Executions);
        Assert.Equal(next.Executions[0].ExecutingEventId, ready.ExecutingEventId);
        Assert.Equal(0, simulator.Executions);
        Assert.Equal(9, reopened.ReadUnfinishedExecutions().Count);
        Assert.Equal(first.Executions[1], reopened.ReadExecutionRecoveryPage(currentSession, null).Executions[0]);
    }

    [Fact]
    public async Task UnsolicitedCaptureUsesOnlyItsIndependentlyAuthorizedOriginalContext()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var cancellation = timeout.Token;
        var command = CreateCommand();
        var fixture = new ReferenceUnsolicitedFixture("UNSOLICITED-002", command.ContextId, command.IssuanceId,
            command.ContextVersion, command.CorrelationSha256, "PRELIMINARY", "15.0", "16.00");
        await using var wire = await Loopback.OpenAsync(CreateSimulator(), fixture, cancellation);
        var session = new SyntheticCaptureSession(wire.Stream, lane.DeviceId, sessionId, TimeProvider.System,
            frame => frame.ContextId == fixture.ContextId && frame.IssuanceId == fixture.IssuanceId &&
                frame.ContextVersion == fixture.ContextVersion && frame.CorrelationSha256 == fixture.CorrelationSha256);
        using var journal = OpenJournal();
        await session.VerifyPeerAsync(() => true, cancellation);
        var capture = await session.ReceiveIdleAsync(journal, () => true, _ => false, cancellation);
        Assert.Equal(CaptureExecutionDisposition.Durable, capture.State);
        var pending = Assert.IsType<PendingCaptureEvidence>(capture.Pending);
        Assert.Null(pending.CommandId);
        Assert.Equal("1", pending.Evidence.Sequence);
        var (_, frame) = pending.Evidence.Decode(null);
        Assert.Equal("15.0", frame.RightLexeme);
        Assert.Equal("16.00", frame.LeftLexeme);
        Assert.Empty(journal.ReadUnfinishedExecutions());
        Assert.True(journal.RecordReceipt(MakeReceipt(pending)));
    }

    [Fact]
    public async Task ReferenceDeviceRestartReplaysExactCommandBytesWithoutExecutingAgain()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var command = ReferenceAcquireV2.From(CreateCommand());
        var first = CreateSimulator();
        var original = await ReadDeviceFrameAsync(first, command, timeout.Token);
        Assert.Equal(1, first.Executions);

        var restarted = CreateSimulator();
        var replay = await ReadDeviceFrameAsync(restarted, command, timeout.Token);
        Assert.Equal(original, replay);
        Assert.Equal(1, restarted.Executions);
        Assert.True(command.Matches(ReferenceCaptureFrameV2.Parse(replay)));
    }

    private async Task<byte[]> ReadDeviceFrameAsync(SyntheticCaptureDevice simulator, ReferenceAcquireV2 command,
        CancellationToken cancellation)
    {
        await using var wire = await Loopback.OpenAsync(simulator, null, cancellation);
        using var reader = new StreamReader(wire.Stream, Encoding.ASCII, leaveOpen: true);
        var challenge = Guid.NewGuid();
        await wire.Stream.WriteAsync(ReferenceCaptureLinkV2.Hello(sessionId, challenge), cancellation);
        var peer = await reader.ReadLineAsync(cancellation);
        Assert.Equal(Encoding.ASCII.GetString(ReferenceCaptureLinkV2.Peer(sessionId, lane.DeviceId, challenge)), peer + "\n");
        await wire.Stream.WriteAsync(command.Encode(), cancellation);
        var frame = await reader.ReadLineAsync(cancellation);
        Assert.NotNull(frame);
        return Encoding.ASCII.GetBytes(frame + "\n");
    }

    private SignedCaptureV2 CreateCommand()
    {
        var now = DateTimeOffset.UtcNow;
        return new SignedCaptureV2("2.0", Guid.NewGuid(), lane.TenantId, Guid.NewGuid(), lane.GatewayId, lane.DeviceId,
            lane.AssignmentId, lane.GenerationText, sessionId, Guid.NewGuid(), Guid.NewGuid(), 1,
            WireJson.Utc(now.AddSeconds(-1)), WireJson.Utc(now.AddSeconds(60)), lane.ProfileLockSha256,
            WireJson.Sha256("synthetic-reading-context"u8), CaptureV2.ReferenceAcquire);
    }

    private static CaptureEvidenceReceiptV2 MakeReceipt(PendingCaptureEvidence pending)
    {
        var evidence = pending.Evidence;
        return new CaptureEvidenceReceiptV2("2.0", Guid.NewGuid().ToString("D"), pending.CommandId?.ToString("D"),
            evidence.RawId, evidence.AssignmentId, evidence.Generation, evidence.Sequence, "DURABLE_RECEIVED",
            evidence.PayloadSha256, evidence.ByteLength, evidence.ProfileLockSha256, WireJson.Utc(DateTimeOffset.UtcNow));
    }

    private string JournalPath => Path.Combine(directory, "test-evidence.db");

    private SyntheticCaptureJournal OpenJournal() => new(JournalPath, lane, journalKey, minimumFreeBytes: 0);

    private SyntheticCaptureDevice CreateSimulator() => new(lane.DeviceId, TimeProvider.System,
        new SyntheticReferenceDeviceLedger(Path.Combine(directory, "test-device.db"), lane.DeviceId));

    public void Dispose() => Directory.Delete(directory, recursive: true);

    private sealed class Loopback(TcpClient client, Task server) : IAsyncDisposable
    {
        public NetworkStream Stream => client.GetStream();

        public static async Task<Loopback> OpenAsync(SyntheticCaptureDevice simulator, ReferenceUnsolicitedFixture? fixture,
            CancellationToken cancellation)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start(1);
            var client = new TcpClient(AddressFamily.InterNetwork);
            try
            {
                await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint, cancellation);
                var peer = await listener.AcceptTcpClientAsync(cancellation);
                return new Loopback(client, RunAsync(peer, simulator, fixture, cancellation));
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }

        private static async Task RunAsync(TcpClient peer, SyntheticCaptureDevice simulator,
            ReferenceUnsolicitedFixture? fixture, CancellationToken cancellation)
        {
            using (peer)
            {
                await simulator.RunSessionAsync(peer.GetStream(), fixture, cancellation);
            }
        }

        public async ValueTask DisposeAsync()
        {
            client.Dispose();
            await server;
        }
    }
}
