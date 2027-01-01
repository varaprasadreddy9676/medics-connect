using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Studio.Twin;

public static class ReferenceTwin
{
    public const int MaximumFixtureBytes = 65_536;
    private static readonly TimeSpan MaximumRun = TimeSpan.FromSeconds(32);
    private static readonly TimeSpan PartialFrameTimeout = TimeSpan.FromSeconds(2);

    public static TwinFixtureV1? DecodeFixture(ReadOnlySpan<byte> document)
    {
        if (document.Length is < 1 or > MaximumFixtureBytes)
            return null;
        try
        {
            return JsonSerializer.Deserialize<TwinFixtureV1>(document, WireJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static async Task<TwinResultV1> RunAsync(TwinFixtureV1 fixture, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(fixture);
        var id = TwinFixtureCompiler.SafeFixtureId(fixture.FixtureId) ? fixture.FixtureId : "";
        TwinPlan plan;
        try
        {
            plan = TwinFixtureCompiler.Compile(fixture);
        }
        catch (TwinFixtureException fault)
        {
            return new("1.0", id, "REFUSED", fault.Message, null, []);
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(MaximumRun);
        var traces = new List<TwinSessionTraceV1>(plan.Sessions.Length);
        try
        {
            await RunSessionsAsync(plan, traces, deadline.Token);
            var matches = traces.All(trace => trace.MatchesExpected);
            return Result(matches ? "MATCH" : "DIFF", matches ? "TWIN_EXPECTATIONS_MATCH" : "TWIN_EXPECTATIONS_DIFFER");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Result("DIFF", "TWIN_FIXTURE_DEADLINE");
        }
        catch (Exception error) when (error is IOException or SocketException or SqliteException or CryptographicException)
        {
            return Result("UNAVAILABLE", "TWIN_REFERENCE_RUNTIME_UNAVAILABLE");
        }

        TwinResultV1 Result(string state, string reason)
        {
            var transcript = traces.ToArray();
            var projection = JsonSerializer.SerializeToUtf8Bytes(new { schemaVersion = "1.0", fixtureId = id, state,
                reasonCode = reason, sessions = transcript }, WireJson.Options);
            return new("1.0", id, state, reason, WireJson.Sha256(projection), transcript);
        }
    }

    private static async Task RunSessionsAsync(TwinPlan plan, List<TwinSessionTraceV1> traces, CancellationToken ct)
    {
        var directory = Directory.CreateTempSubdirectory("dc-studio-twin-");
        var path = Path.Combine(directory.FullName, "journal.db");
        var key = RandomNumberGenerator.GetBytes(32);
        var lane = new LaneIdentity(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1, Guid.NewGuid(),
            WireJson.Sha256("dc.sim.line.v1|studio-twin"u8));
        EdgeJournal? journal = null;
        var prior = Array.Empty<StoredRow>();
        var priorIncidents = 0;
        try
        {
            for (var index = 0; index < plan.Sessions.Length; index++)
            {
                var session = plan.Sessions[index];
                if (journal is null || session.Restart)
                {
                    journal?.Dispose();
                    journal = new EdgeJournal(path, lane, key, maxStoredBytes: 4_194_304, minimumFreeBytes: 0);
                }

                var before = ReadSnapshot(path);
                var wire = await ReplayAsync(session, journal, path, ct);
                var after = ReadSnapshot(path);
                var stable = before.Rows.SequenceEqual(prior) && before.Incidents.Length == priorIncidents &&
                    prior.SequenceEqual(after.Rows.Take(prior.Length)) &&
                    after.Rows.Select(row => row.RawId).Distinct().Count() == after.Rows.Length;
                var rows = after.Rows.Select(row => Describe(row, plan.FramesByDigest)).ToArray();
                var head = journal.ReadPending();
                var headMatches = after.Rows.Length == 0 ? head is null :
                    head is not null && head.RawId == after.Rows[0].RawId &&
                    head.PayloadSha256 == after.Rows[0].Digest && WireJson.Sha256(head.DecodePayload()) == after.Rows[0].Digest;
                var observedIncidents = after.Incidents.Skip(priorIncidents).ToArray();
                var expectedIncidents = session.Reports.Where(code => code is "PARTIAL_TIMEOUT" or "PARTIAL_DISCONNECT");
                var matches = stable && headMatches && wire.ExcessReplies.Length == 0 &&
                    rows.Select(row => row.Sequence).SequenceEqual(Enumerable.Range(1, rows.Length)) &&
                    after.Rows.All(row => plan.FramesByDigest.TryGetValue(row.Digest, out var frame) && row.Length == frame.Bytes.Length) &&
                    wire.BytesRead == session.Writes.Sum(write => write.Bytes.Length) &&
                    wire.AckSuppressed == (session.End == "ACK_LOST") &&
                    wire.Reports.SequenceEqual(session.Reports) && observedIncidents.SequenceEqual(expectedIncidents) &&
                    ChangesMatch(rows, session.Frames) && WritesMatch(wire.Writes, session.Writes);
                traces.Add(new(index + 1, session.Restart, session.End, wire.AckSuppressed, wire.BytesRead,
                    wire.Writes, wire.Reports, observedIncidents, rows, wire.ExcessReplies, stable, matches));
                prior = after.Rows;
                priorIncidents = after.Incidents.Length;
            }
        }
        finally
        {
            journal?.Dispose();
            CryptographicOperations.ZeroMemory(key);
            directory.Delete(recursive: true);
        }
    }

    private static bool WritesMatch(TwinWriteTraceV1[] observed, PlannedWrite[] expected) =>
        observed.Length == expected.Length && observed.Zip(expected).All(pair =>
            pair.First.FullyReadAtGateway && pair.First.ObservedReplies.SequenceEqual(pair.Second.Replies));

    private static bool ChangesMatch(TwinDurableFrameV1[] observed, TwinExpectedFrameV1[] expected) =>
        observed.Length == expected.Length && observed.Zip(expected).All(pair =>
            pair.First.Sequence > 0 && pair.First.FrameId == pair.Second.FrameId &&
            pair.First.CaptureDisposition == pair.Second.CaptureDisposition && pair.First.ReferenceGrammar == pair.Second.ReferenceGrammar);

    private static TwinDurableFrameV1 Describe(StoredRow row, Dictionary<string, PlannedFrame> approved)
    {
        approved.TryGetValue(row.Digest, out var frame);
        var grammar = frame?.Grammar;
        return new(row.Sequence, frame?.Id, row.Length, row.Digest, row.Disposition,
            grammar is null ? "INVALID" : grammar.ContextIdentifier.Length == 0 ? "MISSING_CONTEXT" : "VALID",
            grammar?.MessageId, grammar?.ContextIdentifier, grammar?.Right, grammar?.Left);
    }

    private static async Task<WireObservation> ReplayAsync(PlannedSession session, EdgeJournal journal, string path,
        CancellationToken ct)
    {
        using var sessionDeadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        sessionDeadline.CancelAfter(TimeSpan.FromSeconds(6));
        var token = sessionDeadline.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start(backlog: 1);
        using var fixture = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
        await fixture.ConnectAsync((IPEndPoint)listener.LocalEndpoint, token);
        using var gateway = await listener.AcceptTcpClientAsync(token);
        gateway.NoDelay = true;
        listener.Stop();
        if (gateway.Client.RemoteEndPoint is not IPEndPoint peer ||
            fixture.Client.LocalEndPoint is not IPEndPoint sender || !peer.Equals(sender) ||
            !peer.Address.Equals(IPAddress.Loopback))
            throw new IOException("Unexpected peer on private twin listener.");

        var reports = new List<string>();
        var writes = new List<TwinWriteTraceV1>();
        var extras = new List<string>();
        var observed = new TwinObservedStream(gateway.GetStream());
        var suppressAcknowledgement = session.End == "ACK_LOST";
        var durableAckSuppressed = false;
        var gatewayTask = ServeAsync();
        try
        {
            await using var fixtureStream = fixture.GetStream();
            var totalSent = 0;
            foreach (var write in session.Writes)
            {
                await fixtureStream.WriteAsync(write.Bytes, token);
                totalSent += write.Bytes.Length;
                var readAtGateway = await observed.WaitUntilReadAsync(totalSent, token);
                var replies = new List<string>(write.Replies.Length);
                foreach (var _ in write.Replies)
                {
                    var reply = await ReadReplyAsync(fixtureStream, token);
                    if (reply is null)
                        break;
                    replies.Add(reply);
                }
                writes.Add(new(write.Bytes.Length, Convert.ToBase64String(write.Bytes), replies.ToArray(), readAtGateway));
                if (!readAtGateway || replies.Count != write.Replies.Length)
                    break;
            }

            if (session.End == "PEER_EOF")
                fixture.Client.Shutdown(SocketShutdown.Send);
            while (await ReadReplyAsync(fixtureStream, token) is { } extra)
            {
                if (extras.Count == TwinFixtureCompiler.MaxReplies)
                    throw new IOException("Reference gateway exceeded the twin reply bound.");
                extras.Add(extra);
            }
            await gatewayTask;
            return new(observed.BytesRead, durableAckSuppressed, writes.ToArray(), extras.ToArray(), reports.ToArray());
        }
        finally
        {
            await sessionDeadline.CancelAsync();
            try { await gatewayTask; }
            catch (OperationCanceledException) when (sessionDeadline.IsCancellationRequested) { }
        }

        async Task ServeAsync()
        {
            await using (observed)
            {
                try
                {
                    await ReferenceDeviceSession.RunAsync(observed, journal, PartialFrameTimeout, reports.Add, token,
                        Guid.NewGuid(), static () => true, Acknowledge);
                }
                finally
                {
                    observed.EndReads();
                }
            }
        }

        bool Acknowledge(Guid raw)
        {
            var durable = ReadSnapshot(path).Rows.Any(row => row.RawId == raw.ToString("D"));
            if (suppressAcknowledgement)
                durableAckSuppressed = durable;
            return durable && !suppressAcknowledgement;
        }
    }

    private static async Task<string?> ReadReplyAsync(Stream stream, CancellationToken ct)
    {
        var bytes = new byte[128];
        for (var index = 0; index < bytes.Length; index++)
        {
            if (await stream.ReadAsync(bytes.AsMemory(index, 1), ct) == 0)
                return index == 0 ? null : throw new IOException("Reference reply closed mid-line.");
            if (bytes[index] == (byte)'\n')
                return Encoding.ASCII.GetString(bytes.AsSpan(0, index + 1));
            if (bytes[index] > 127)
                throw new IOException("Reference reply was not ASCII.");
        }
        throw new IOException("Reference reply exceeded the twin bound.");
    }

    private static Snapshot ReadSnapshot(string path)
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false, DefaultTimeout = 2
        }.ToString());
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT sequence,raw_id,byte_length,payload_digest,disposition FROM frames ORDER BY sequence;
            SELECT reason FROM frame_incidents ORDER BY rowid;
            """;
        using var reader = command.ExecuteReader();
        var rows = new List<StoredRow>();
        while (reader.Read())
        {
            var disposition = reader.GetString(4);
            rows.Add(new(reader.GetInt32(0), reader.GetString(1), reader.GetInt32(2), reader.GetString(3),
                disposition.Length == 0 ? "QUEUED" : disposition));
        }
        reader.NextResult();
        var incidents = new List<string>();
        while (reader.Read())
            incidents.Add(reader.GetString(0));
        return new(rows.ToArray(), incidents.ToArray());
    }

    private sealed record WireObservation(int BytesRead, bool AckSuppressed, TwinWriteTraceV1[] Writes,
        string[] ExcessReplies, string[] Reports);
    private sealed record Snapshot(StoredRow[] Rows, string[] Incidents);
    private sealed record StoredRow(int Sequence, string RawId, int Length, string Digest, string Disposition);
}
