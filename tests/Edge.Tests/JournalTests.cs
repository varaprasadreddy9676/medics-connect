using System.Linq;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using Microsoft.Data.Sqlite;
using Xunit;

namespace DeviceConnect.Edge.Tests;

public sealed class JournalTests : IDisposable
{
    private const string First = "DC1|MID=SIM-0001|CTX=TEST-ORDER-1001|R=15.0|L=16.00\n";
    private const string SameValues = "DC1|MID=SIM-0002|CTX=TEST-ORDER-1001|R=15.0|L=16.00\n";
    private static readonly Uri SyntheticCloud = new("https://localhost:9443");
    private readonly string scratch = Directory.CreateTempSubdirectory("dc-edge-test-").FullName;
    private readonly byte[] key = RandomNumberGenerator.GetBytes(32);
    private readonly Guid epoch = Guid.NewGuid();
    private readonly LaneIdentity lane = new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1,
        Guid.NewGuid(), new string('1', 64));

    private string JournalPath => Path.Combine(scratch, "journal.db");

    [Fact]
    public async Task FragmentedAndCoalescedTcpFramesAreDurableBeforeAcknowledgement()
    {
        using var journal = OpenJournal();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var device = new TcpClient();
        await device.ConnectAsync((IPEndPoint)listener.LocalEndpoint, timeout.Token);
        using var gateway = await listener.AcceptTcpClientAsync(timeout.Token);
        var session = ReferenceDeviceSession.RunAsync(gateway.GetStream(), journal, TimeSpan.FromSeconds(2), null, timeout.Token);
        await using var stream = device.GetStream();
        using var replies = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);

        await stream.WriteAsync("DC1|MID=SIM-"u8.ToArray(), timeout.Token);
        await stream.WriteAsync(Encoding.ASCII.GetBytes(First["DC1|MID=SIM-".Length..] + SameValues), timeout.Token);
        Assert.Equal("ACK|SIM-0001", await replies.ReadLineAsync(timeout.Token));
        Assert.Equal("ACK|SIM-0002", await replies.ReadLineAsync(timeout.Token));

        using var restarted = OpenJournal();
        Assert.Equal(2, restarted.GetStatus().PendingCount);
        var head = Assert.IsType<RawEnvelope>(restarted.ReadPending());
        Assert.Equal("1", head.Sequence);
        Assert.Equal(Encoding.ASCII.GetBytes(First), head.DecodePayload());
        Assert.True(restarted.RecordReceipt(ReceiptFor(head)));
        Assert.Equal("2", restarted.ReadPending()?.Sequence);

        device.Client.Shutdown(SocketShutdown.Send);
        await session.WaitAsync(timeout.Token);
    }

    [Fact]
    public async Task LostAcknowledgementAfterCommitKeepsStableRawIdAcrossRestart()
    {
        string rawId;
        using (var journal = OpenJournal())
        {
            var connection = new ThrowOnAck(Encoding.ASCII.GetBytes(First), () =>
            {
                using var independentReader = OpenJournal();
                Assert.Equal(1, independentReader.GetStatus().PendingCount);
            });
            using var stream = connection;
            await Assert.ThrowsAsync<IOException>(() => ReferenceDeviceSession.RunAsync(
                stream, journal, TimeSpan.FromSeconds(1), null, CancellationToken.None));
            rawId = Assert.IsType<RawEnvelope>(journal.ReadPending()).RawId;
        }

        using var restarted = OpenJournal();
        var replay = restarted.Capture(Encoding.ASCII.GetBytes(First), Guid.NewGuid());
        Assert.Equal("ACK|SIM-0001\n", replay.Reply);
        Assert.Equal(rawId, replay.RawId?.ToString("D"));
        Assert.Equal(1, replay.Sequence);
        Assert.Equal(1, restarted.GetStatus().PendingCount);
    }

    [Fact]
    public void SourceCollisionPreservesBothRawFramesAndOtherEqualMeasurementsRemainDistinct()
    {
        var modified = First.Replace("15.0", "19.0");
        using var journal = OpenJournal();
        var initial = journal.Capture(Encoding.ASCII.GetBytes(First), epoch);
        var collision = journal.Capture(Encoding.ASCII.GetBytes(modified), epoch);
        var collisionReplay = journal.Capture(Encoding.ASCII.GetBytes(modified), Guid.NewGuid());
        var equalMeasurement = journal.Capture(Encoding.ASCII.GetBytes(SameValues), epoch);

        Assert.Equal("NAK|SIM-0001|CONFLICT\n", collision.Reply);
        Assert.Equal(2, collision.Sequence);
        Assert.Equal(collision, collisionReplay);
        Assert.Equal(3, equalMeasurement.Sequence);
        Assert.NotEqual(initial.RawId, equalMeasurement.RawId);

        Assert.True(journal.RecordReceipt(ReceiptFor(Assert.IsType<RawEnvelope>(journal.ReadPending()))));
        var second = Assert.IsType<RawEnvelope>(journal.ReadPending());
        Assert.Equal(collision.RawId?.ToString("D"), second.RawId);
        Assert.Equal(Encoding.ASCII.GetBytes(modified), second.DecodePayload());
    }

    [Fact]
    public void RollbackAndBudgetRefusalDoNotConsumeSequence()
    {
        using (var full = OpenJournal(maxStoredBytes: 1))
        {
            var refusal = full.Capture(Encoding.ASCII.GetBytes(First), epoch);
            Assert.Equal("NAK|SIM-0001|STORAGE\n", refusal.Reply);
            Assert.Null(refusal.RawId);
            Assert.Equal("STORAGE", full.GetStatus().LastErrorCode);
            Assert.Null(full.ReadPending());
        }

        using var journal = OpenJournal();
        ExecuteSql("""
            CREATE TRIGGER fail_frame_insert BEFORE INSERT ON frames
            BEGIN SELECT RAISE(ABORT, 'synthetic disk write failure'); END;
            """);
        var writeFailure = journal.Capture(Encoding.ASCII.GetBytes(First), epoch);
        Assert.Equal("NAK|SIM-0001|STORAGE\n", writeFailure.Reply);
        Assert.Null(writeFailure.Sequence);
        Assert.Null(journal.ReadPending());

        ExecuteSql("DROP TRIGGER fail_frame_insert");
        var captured = journal.Capture(Encoding.ASCII.GetBytes(First), epoch);
        Assert.Equal("ACK|SIM-0001\n", captured.Reply);
        Assert.Equal(1, captured.Sequence);
    }

    [Fact]
    public void MalformedCompleteAndPartialFramesHaveDifferentDurableDispositions()
    {
        using var journal = OpenJournal();

        Assert.True(journal.RecordIncomplete("DC1|MID=SIM-00"u8, epoch, "PARTIAL_DISCONNECT"));
        Assert.Null(journal.ReadPending());
        Assert.Equal("PARTIAL_DISCONNECT", journal.GetStatus().LastErrorCode);
        Assert.Equal(1L, ExecuteSql("SELECT COUNT(*) FROM frame_incidents"));

        var malformed = journal.Capture("unrecognized-complete\n"u8, epoch);
        Assert.Equal("NAK||BAD_FRAME\n", malformed.Reply);
        Assert.Equal(1, malformed.Sequence);
        var accepted = Assert.IsType<RawEnvelope>(journal.ReadPending());
        Assert.Null(accepted.SourceMessageId);
        Assert.Equal("unrecognized-complete\n"u8.ToArray(), accepted.DecodePayload());
    }

    [Fact]
    public async Task OversizeTcpFrameRetainsBoundedIncidentWithoutConsumingSequence()
    {
        using var journal = OpenJournal();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var device = new TcpClient();
        await device.ConnectAsync((IPEndPoint)listener.LocalEndpoint, timeout.Token);
        using var gateway = await listener.AcceptTcpClientAsync(timeout.Token);
        var faults = new List<string>();
        var session = ReferenceDeviceSession.RunAsync(gateway.GetStream(), journal, TimeSpan.FromSeconds(2), faults.Add, timeout.Token);
        await using var stream = device.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(new string('X', SimulatorLine.MaximumBytes + 1) + "\n"), timeout.Token);
        using var replies = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);

        Assert.Equal("NAK||BAD_FRAME", await replies.ReadLineAsync(timeout.Token));
        await session.WaitAsync(timeout.Token);
        Assert.Equal(["FRAME_TOO_LONG"], faults);
        Assert.Null(journal.ReadPending());
        Assert.Equal(1L, ExecuteSql("SELECT COUNT(*) FROM frame_incidents"));
    }

    [Fact]
    public void EncryptedStorageIsBoundToKeyAssignmentAndRow()
    {
        using var journal = OpenJournal();
        journal.Capture(Encoding.ASCII.GetBytes(First), epoch);
        var onDisk = File.ReadAllBytes(JournalPath);
        Assert.True(onDisk.AsSpan().IndexOf("SIM-0001"u8) < 0);
        Assert.True(onDisk.AsSpan().IndexOf("TEST-ORDER-1001"u8) < 0);
        Assert.True(onDisk.AsSpan().IndexOf("15.0|L=16.00"u8) < 0);

        Assert.Throws<CryptographicException>(() => new EdgeJournal(JournalPath, lane, RandomNumberGenerator.GetBytes(32)));
        Assert.Throws<CryptographicException>(() => new EdgeJournal(JournalPath, lane with { Generation = 2 }, key));
        ExecuteSql("UPDATE frames SET disposition = 'CONFLICT' WHERE sequence = 1");
        Assert.ThrowsAny<CryptographicException>(() => journal.ReadPending());
    }

    [Fact]
    public async Task ExactConcurrentCapturesHaveOneRawIdAndSequence()
    {
        using var journal = OpenJournal();
        var captures = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
            journal.Capture(Encoding.ASCII.GetBytes(First), Guid.NewGuid()))));
        Assert.All(captures, capture => Assert.Equal(captures[0], capture));
        Assert.Equal("ACK|SIM-0001\n", captures[0].Reply);
        Assert.Equal(1, captures[0].Sequence);
        Assert.Equal(1, journal.GetStatus().PendingCount);
    }

    [Fact]
    public void OnlyMatchingHeadReceiptCanAdvancePersistentSpool()
    {
        RawReceipt firstReceipt;
        using (var journal = OpenJournal())
        {
            journal.Capture(Encoding.ASCII.GetBytes(First), epoch);
            journal.Capture(Encoding.ASCII.GetBytes(SameValues), epoch);
            var first = Assert.IsType<RawEnvelope>(journal.ReadPending());
            firstReceipt = ReceiptFor(first);

            Assert.False(journal.RecordReceipt(firstReceipt with { ProfileLockSha256 = new string('0', 64) }));
            Assert.Equal(2, journal.GetStatus().PendingCount);
            Assert.True(journal.RecordReceipt(firstReceipt));
        }

        using var restarted = OpenJournal();
        Assert.Equal("2", restarted.ReadPending()?.Sequence);
        Assert.True(restarted.RecordReceipt(firstReceipt));
        Assert.False(restarted.RecordReceipt(firstReceipt with { ReceiptId = Guid.NewGuid().ToString("D") }));
        Assert.Equal(1, restarted.GetStatus().PendingCount);
        Assert.NotNull(restarted.GetStatus().LastReceiptAtUtc);
    }

    [Fact]
    public async Task LostUploadResponseRetriesIdenticalEnvelopeBeforeAdvancingToNextFrame()
    {
        using var journal = OpenJournal();
        journal.Capture(Encoding.ASCII.GetBytes(First), epoch);
        journal.Capture(Encoding.ASCII.GetBytes(SameValues), epoch);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var submitted = new List<RawEnvelope>();
        using var client = new HttpClient(new CloudStub(async (request, cancellationToken) =>
        {
            Assert.Equal("/api/v1/edge/raw-records", request.RequestUri?.AbsolutePath);
            var payload = await request.Content!.ReadFromJsonAsync<RawEnvelope>(WireJson.Options, cancellationToken);
            var envelope = Assert.IsType<RawEnvelope>(payload);
            submitted.Add(envelope);
            if (submitted.Count == 1)
            {
                throw new HttpRequestException("Synthetic loss after cloud commit.");
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(ReceiptFor(envelope), options: WireJson.Options),
            };
        }));
        var uploader = new EdgeUploader(client, SyntheticCloud, journal);
        var run = uploader.RunAsync(null, timeout.Token);
        while (journal.GetStatus().PendingCount > 0)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(25), timeout.Token);
        }

        await timeout.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
        Assert.Equal(3, submitted.Count);
        Assert.Equal(submitted[0], submitted[1]);
        Assert.Equal("2", submitted[2].Sequence);
    }

    [Fact]
    public async Task ConflictHoldSurvivesRestartAndStopsNetworkRetries()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var client = new HttpClient(new CloudStub((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.Conflict))));
        using (var journal = OpenJournal())
        {
            journal.Capture(Encoding.ASCII.GetBytes(First), epoch);
            await new EdgeUploader(client, SyntheticCloud, journal).RunAsync(null, timeout.Token);
            Assert.Equal(1, journal.GetStatus().PendingCount);
        }

        using var restarted = OpenJournal();
        using var newClient = new HttpClient(new CloudStub((_, _) => throw new InvalidOperationException("Held lane made a request.")));
        await new EdgeUploader(newClient, SyntheticCloud, restarted).RunAsync(null, timeout.Token);
        Assert.Equal("LANE_CONFLICT", restarted.GetStatus().LastErrorCode);
        Assert.NotNull(restarted.ReadPending());
    }

    [Fact]
    public void HeartbeatContainsOnlyBoundedOperationalMetadata()
    {
        using var journal = OpenJournal();
        journal.Capture(Encoding.ASCII.GetBytes(First), epoch);
        using var client = new HttpClient(new CloudStub((_, _) =>
            throw new InvalidOperationException("Creating an operational sample must not send a network request.")));

        var heartbeat = new EdgeHeartbeat(client, SyntheticCloud, journal).CreateSample("CONNECTED");
        Assert.True(heartbeat.IsValid());
        Assert.Equal(1, heartbeat.TotalPendingRecords);
        Assert.Equal(First.Length, heartbeat.PendingBytes);
        Assert.Equal("CONNECTED", Assert.Single(heartbeat.Assignments).ConnectionState);
        var document = JsonSerializer.Serialize(heartbeat, WireJson.Options);
        Assert.DoesNotContain("SIM-0001", document);
        Assert.DoesNotContain("TEST-ORDER-1001", document);
        Assert.DoesNotContain("payloadBase64", document);
    }

    private EdgeJournal OpenJournal(long maxStoredBytes = 104_857_600) =>
        new(JournalPath, lane, key, maxStoredBytes, minimumFreeBytes: 0);

    private object? ExecuteSql(string sql)
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = JournalPath,
            Pooling = false,
        }.ToString());
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }

    private static RawReceipt ReceiptFor(RawEnvelope envelope) => new(
        "1.0", Guid.NewGuid().ToString("D"), envelope.RawId, envelope.AssignmentId,
        envelope.Generation, envelope.Sequence, "DURABLE_RECEIVED", envelope.PayloadSha256,
        envelope.ByteLength, envelope.ProfileLockSha256, WireJson.Utc(DateTimeOffset.UtcNow));

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(key);
        Directory.Delete(scratch, recursive: true);
    }

    private sealed class ThrowOnAck(byte[] data, Action inspectJournal) : MemoryStream(data)
    {
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            inspectJournal();
            throw new IOException("Synthetic link loss before delivery of the acknowledgement.");
        }
    }

    private sealed class CloudStub(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            respond(request, cancellationToken);
    }
}
