using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using Microsoft.Data.Sqlite;

internal static class EdgeAckCrashProbe
{
    internal const string ChildArgument = "--synthetic-edge-ack-crash-child";
    private const string RawPath = "/api/v1/edge/raw-records";

    internal static async Task RunAsync(HttpClient ingress, LaneIdentity lane, byte[] frame, string directory)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = deadline.Token;
        var journalPath = Path.Combine(directory, "crash-spool.db");
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var setup = new ChildSetup(journalPath, lane, key, HoldAck: true);
            RawEnvelope committed;
            RawReceipt originalReceipt;
            using (var edge = StartChild())
            {
                try
                {
                    using var device = await SendFrameAsync(edge, setup, frame, ct);
                    committed = await ReadCommittedAsync(edge, ct);
                    Require(committed.Sequence == "1" && committed.DecodePayload().AsSpan().SequenceEqual(frame),
                        "the pre-ACK evidence is the exact original frame at the first sequence");
                    Require(device.Available == 0 && !edge.HasExited, "the original edge is alive with no device ACK");

                    // Let an independent uplink commit while the edge is still before its ACK write.
                    // Do not write the cloud receipt to SQLite before killing the edge process.
                    originalReceipt = await SubmitAsync(ingress, committed, HttpStatusCode.Created, ct);
                    edge.Kill();
                    await edge.WaitForExitAsync(ct);
                    Require(edge.ExitCode != 0, "the original edge exited abruptly");
                    await RequireConnectionClosedWithoutAckAsync(device.GetStream(), ct);
                }
                finally
                {
                    await KillIfRunningAsync(edge);
                }
            }

            Require(new FileInfo(journalPath + "-wal") is { Exists: true, Length: > 32 },
                "the killed edge left a SQLite WAL to recover");

            using (var edge = StartChild())
            {
                try
                {
                    using var device = await SendFrameAsync(edge, setup with { HoldAck = false }, frame, ct);
                    var replayed = await ReadCommittedAsync(edge, ct);
                    Require(replayed == committed, "a new process reused the exact durable envelope and raw ID");
                    using var reply = new StreamReader(device.GetStream(), Encoding.ASCII, leaveOpen: true);
                    Require(await reply.ReadLineAsync(ct) == $"ACK|{committed.SourceMessageId}", "the retransmit received its ACK");
                    device.Client.Shutdown(SocketShutdown.Send);
                    await edge.WaitForExitAsync(ct);
                    Require(edge.ExitCode == 0, "the restarted edge closed normally after the retransmit");
                }
                finally
                {
                    await KillIfRunningAsync(edge);
                }
            }

            using (var spool = new EdgeJournal(journalPath, lane, key))
            {
                Require(spool.GetStatus().PendingCount == 1 && spool.ReadPending() == committed,
                    "the device retransmit did not make a second pending frame");
                var replayReceipt = await SubmitAsync(ingress, committed, HttpStatusCode.OK, ct);
                var lookup = await ingress.GetFromJsonAsync<RawReceipt>($"{RawPath}/{committed.RawId}/receipt", WireJson.Options, ct);
                Require(replayReceipt == originalReceipt && lookup == originalReceipt && spool.RecordReceipt(replayReceipt),
                    "the exact cloud receipt reconciles the original journal record");
            }

            using var reopened = new EdgeJournal(journalPath, lane, key);
            Require(reopened.GetStatus().PendingCount == 0 && reopened.RecordReceipt(originalReceipt),
                "the exact receipt remains durable on reopening");
            var assignments = await ingress.GetFromJsonAsync<ActiveAssignment[]>("/api/v1/edge/assignments", WireJson.Options, ct);
            Require(assignments is [{ ExpectedSequence: "2" }] && assignments[0].AssignmentId == committed.AssignmentId,
                "both replays left the cloud lane with a single accepted sequence");
            Console.WriteLine("PASS edge killed after SQLite commit and before TCP ACK; restart reconciled the same raw ID and cloud receipt.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    internal static async Task RunChildAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = deadline.Token;
        var header = await Console.In.ReadLineAsync(ct) ?? throw new InvalidDataException("Missing synthetic setup.");
        var setup = JsonSerializer.Deserialize<ChildSetup>(header, WireJson.Options) ??
            throw new InvalidDataException("Invalid synthetic setup.");
        using var spool = new EdgeJournal(setup.Path, setup.Lane, setup.Key);
        CryptographicOperations.ZeroMemory(setup.Key);
        // Keep a read snapshot open so last-connection cleanup cannot checkpoint the capture before process loss.
        using var anchor = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = setup.Path, Pooling = false }.ToString());
        anchor.Open();
        using var snapshot = anchor.BeginTransaction(deferred: true);
        using (var beforeCapture = anchor.CreateCommand())
        {
            beforeCapture.Transaction = snapshot;
            beforeCapture.CommandText = "SELECT count(*) FROM frames";
            var expected = setup.HoldAck ? 0L : 1L;
            Require(beforeCapture.ExecuteScalar() is long count && count == expected,
                "the child sees the expected original SQLite frame count before TCP capture");
        }
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Console.WriteLine(((IPEndPoint)listener.LocalEndpoint).Port.ToString(CultureInfo.InvariantCulture));
        Console.Out.Flush();
        using var device = await listener.AcceptTcpClientAsync(ct);
        await ReferenceDeviceSession.RunAsync(device.GetStream(), spool, TimeSpan.FromSeconds(2), null, ct,
            Guid.NewGuid(), static () => true, rawId =>
            {
                var captured = spool.ReadPending();
                Require(captured is not null && captured.RawId == rawId.ToString("D"), "the ACK is for the committed raw ID");
                Console.WriteLine(JsonSerializer.Serialize(captured, WireJson.Options));
                Console.Out.Flush();
                if (setup.HoldAck)
                {
                    // The parent keeps stdin open until it kills this process. EOF still refuses the ACK.
                    Console.ReadLine();
                    return false;
                }
                return true;
            });
    }

    private static Process StartChild()
    {
        var start = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            UseShellExecute = false
        };
        start.ArgumentList.Add(typeof(EdgeAckCrashProbe).Assembly.Location);
        start.ArgumentList.Add(ChildArgument);
        return Process.Start(start) ?? throw new InvalidOperationException("Could not start the synthetic edge child.");
    }

    private static async Task<TcpClient> SendFrameAsync(Process edge, ChildSetup setup, byte[] frame, CancellationToken ct)
    {
        await edge.StandardInput.WriteLineAsync(JsonSerializer.Serialize(setup, WireJson.Options).AsMemory(), ct);
        await edge.StandardInput.FlushAsync(ct);
        var portText = await edge.StandardOutput.ReadLineAsync(ct);
        Require(ushort.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port != 0,
            "the synthetic edge announced a loopback port");

        var device = new TcpClient();
        try
        {
            await device.ConnectAsync(IPAddress.Loopback, port, ct);
            await device.GetStream().WriteAsync(frame, ct);
            return device;
        }
        catch
        {
            device.Dispose();
            throw;
        }
    }

    private static async Task<RawEnvelope> ReadCommittedAsync(Process edge, CancellationToken ct)
    {
        var evidence = await edge.StandardOutput.ReadLineAsync(ct) ?? throw new InvalidDataException("No pre-ACK evidence.");
        return JsonSerializer.Deserialize<RawEnvelope>(evidence, WireJson.Options) ??
            throw new InvalidDataException("Invalid pre-ACK evidence.");
    }

    private static async Task RequireConnectionClosedWithoutAckAsync(NetworkStream stream, CancellationToken ct)
    {
        try
        {
            Require(await stream.ReadAsync(new byte[1], ct) == 0, "no reply byte reached the device before the process died");
        }
        catch (IOException error) when (error.InnerException is SocketException
            { SocketErrorCode: SocketError.ConnectionReset or SocketError.ConnectionAborted })
        {
            // A forcibly terminated peer may close with a TCP reset.
        }
    }

    private static async Task<RawReceipt> SubmitAsync(HttpClient ingress, RawEnvelope envelope, HttpStatusCode status,
        CancellationToken ct)
    {
        using var reply = await ingress.PostAsJsonAsync(RawPath, envelope, WireJson.Options, ct);
        Require(reply.StatusCode == status, $"ingress returned {(int)status} for the exact envelope");
        var receipt = await reply.Content.ReadFromJsonAsync<RawReceipt>(WireJson.Options, ct);
        return receipt is not null && receipt.Matches(envelope) ? receipt :
            throw new InvalidDataException("Ingress did not return a receipt for the exact envelope.");
    }

    private static async Task KillIfRunningAsync(Process edge)
    {
        if (edge.HasExited)
            return;

        edge.Kill();
        await edge.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
    }

    private static void Require(bool condition, string proof)
    {
        if (!condition)
            throw new InvalidOperationException($"Edge ACK crash proof failed: {proof}.");
    }

    private sealed record ChildSetup(string Path, LaneIdentity Lane, byte[] Key, bool HoldAck);
}
