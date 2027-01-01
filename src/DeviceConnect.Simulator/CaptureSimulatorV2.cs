using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;

namespace DeviceConnect.Simulator;

public static class CaptureSimulatorV2
{
    public static async Task<int> RunAsync(string[] args)
    {
        if (args.Length is < 3 or > 4 ||
            !int.TryParse(args[0], NumberStyles.None, CultureInfo.InvariantCulture, out var port) ||
            port is < 1 or > 65_535 || !WireJson.IsId(args[1]))
        {
            Console.Error.WriteLine("Usage: DeviceConnect.Simulator --capture-v2 <loopback-port> <synthetic-device-uuid> <private-state-directory> [unsolicited-fixture.json]");
            return 2;
        }

        ReferenceUnsolicitedFixture? fixture = null;
        try
        {
            if (args.Length == 4)
            {
                using var file = new FileStream(args[3], FileMode.Open, FileAccess.Read, FileShare.Read);
                if (file.Length is < 1 or > 4096)
                {
                    throw new InvalidDataException("The unsolicited fixture size is invalid.");
                }

                fixture = await JsonSerializer.DeserializeAsync<ReferenceUnsolicitedFixture>(file, WireJson.Options);
                if (fixture is null || fixture.AsFrame(Guid.NewGuid()).Mode != ReferenceCaptureFrameV2.Unsolicited)
                {
                    throw new InvalidDataException("The unsolicited fixture is invalid.");
                }

                _ = fixture.AsFrame(Guid.NewGuid()).Encode();
            }
        }
        catch (Exception error) when (error is IOException or InvalidDataException or JsonException or FormatException or WireException)
        {
            Console.Error.WriteLine("INVALID_SYNTHETIC_UNSOLICITED_FIXTURE");
            return 1;
        }

        using var stop = new CancellationTokenSource();
        Console.CancelKeyPress += (_, signal) =>
        {
            signal.Cancel = true;
            stop.Cancel();
        };

        var state = Path.GetFullPath(args[2]);
        if (!OperatingSystem.IsWindows())
        {
            var privateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            Directory.CreateDirectory(state, privateMode);
            if ((File.GetAttributes(state) & FileAttributes.ReparsePoint) != 0 ||
                (File.GetUnixFileMode(state) & ~privateMode) != 0)
            {
                Console.Error.WriteLine("SYNTHETIC_CAPTURE_STATE_DIRECTORY_REFUSED");
                return 1;
            }
        }
        else
        {
            Directory.CreateDirectory(state);
        }

        var device = new SyntheticCaptureDevice(Guid.Parse(args[1]), TimeProvider.System,
            new SyntheticReferenceDeviceLedger(Path.Combine(state, "reference-capture-device.sqlite"), Guid.Parse(args[1])));
        using var listener = new TcpListener(IPAddress.Loopback, port);
        listener.Start(backlog: 1);
        Console.WriteLine($"Synthetic capture device listening on loopback port {port}.");
        try
        {
            while (!stop.IsCancellationRequested)
            {
                using var peer = await listener.AcceptTcpClientAsync(stop.Token);
                await using var stream = peer.GetStream();
                try
                {
                    await device.RunSessionAsync(stream, fixture, stop.Token);
                }
                catch (Exception error) when (error is IOException or WireException ||
                    (error is OperationCanceledException && !stop.IsCancellationRequested))
                {
                    Console.Error.WriteLine("SYNTHETIC_CAPTURE_SESSION_CLOSED");
                }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
        }

        return 0;
    }
}

public sealed record ReferenceUnsolicitedFixture(
    string SourceMessageId, Guid ContextId, Guid IssuanceId, int ContextVersion, string CorrelationSha256,
    string SourceStatus, string RightLexeme, string LeftLexeme)
{
    public ReferenceCaptureFrameV2 AsFrame(Guid session) => new(ReferenceCaptureFrameV2.Unsolicited,
        SourceMessageId, null, session, ContextId, IssuanceId, ContextVersion, CorrelationSha256,
        SourceStatus, RightLexeme, LeftLexeme);
}

public sealed class SyntheticCaptureDevice(Guid configuredDeviceId, TimeProvider clock,
    SyntheticReferenceDeviceLedger? durableStore = null)
{
    private const int MaximumExecutions = 4096;
    private readonly Dictionary<Guid, StoredExecution> commands = [];
    private readonly Dictionary<string, Guid> acknowledgements = new(StringComparer.Ordinal);
    private int active;

    public int Executions => durableStore?.ExecutionCount() ?? commands.Count;

    public async Task RunSessionAsync(Stream stream, ReferenceUnsolicitedFixture? fixture, CancellationToken cancellationToken)
    {
        if (configuredDeviceId == Guid.Empty || Interlocked.Exchange(ref active, 1) != 0)
        {
            throw new IOException("The reference device is unavailable or already has an exclusive session.");
        }

        try
        {
            var reader = new DeviceReader(stream);
            byte[]? opener;
            using (var initial = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                initial.CancelAfter(TimeSpan.FromSeconds(5));
                opener = await reader.NextAsync(initial.Token);
            }

            if (opener is null)
            {
                return;
            }

            var hello = ReferenceCaptureLinkV2.ReadHello(opener);
            await SendAsync(stream, ReferenceCaptureLinkV2.Peer(hello.Session, configuredDeviceId, hello.Nonce), cancellationToken);

            if (fixture is not null)
            {
                await SendAsync(stream, fixture.AsFrame(hello.Session).Encode(), cancellationToken);
            }

            while (await reader.NextAsync(cancellationToken) is { } request)
            {
                if (request.AsSpan().StartsWith("DC2|ACK|"u8))
                {
                    var ack = ReferenceCaptureLinkV2.ReadAck(request);
                    var known = durableStore?.HasSource(hello.Session, ack.SourceMessageId) ??
                        commands.Values.Any(command => command.Request.DeviceSessionId == hello.Session &&
                            ReferenceCaptureFrameV2.SourceIdForCommand(command.Request.CommandId) == ack.SourceMessageId);
                    if (!known && fixture?.SourceMessageId != ack.SourceMessageId)
                    {
                        throw new WireException("SYNTHETIC_ACK_IDENTITY_CONFLICT");
                    }

                    if (durableStore is not null)
                    {
                        durableStore.SaveAck(ack.SourceMessageId, ack.RawId);
                    }
                    else
                    {
                        if (acknowledgements.TryGetValue(ack.SourceMessageId, out var retained) && retained != ack.RawId)
                        {
                            throw new WireException("SYNTHETIC_ACK_IDENTITY_CONFLICT");
                        }

                        acknowledgements.TryAdd(ack.SourceMessageId, ack.RawId);
                    }
                    continue;
                }

                var command = ReferenceAcquireV2.Parse(request);
                if (command.DeviceSessionId != hello.Session)
                {
                    throw new WireException("SYNTHETIC_WRONG_SESSION");
                }

                byte[] response;
                if (durableStore is not null)
                {
                    response = durableStore.Execute(command, () => NewFrame(command));
                }
                else
                {
                    if (!commands.TryGetValue(command.CommandId, out var stored))
                    {
                        if (commands.Count >= MaximumExecutions)
                        {
                            throw new WireException("SYNTHETIC_CAPTURE_REFUSED");
                        }

                        stored = new StoredExecution(command, NewFrame(command));
                        commands.Add(command.CommandId, stored);
                    }
                    else if (stored.Request != command)
                    {
                        throw new WireException("SYNTHETIC_COMMAND_IDENTITY_CONFLICT");
                    }

                    response = stored.Bytes;
                }

                await SendAsync(stream, response, cancellationToken);
            }
        }
        finally
        {
            Volatile.Write(ref active, 0);
        }
    }

    private byte[] NewFrame(ReferenceAcquireV2 command)
    {
        if (!DateTimeOffset.TryParseExact(command.DeadlineUtc, WireJson.UtcFormat, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out var expiry) || clock.GetUtcNow() >= expiry)
        {
            throw new WireException("SYNTHETIC_CAPTURE_REFUSED");
        }

        return new ReferenceCaptureFrameV2(ReferenceCaptureFrameV2.OnDemand,
            ReferenceCaptureFrameV2.SourceIdForCommand(command.CommandId), command.CommandId, command.DeviceSessionId,
            command.ContextId, command.IssuanceId, command.ContextVersion, command.CorrelationSha256,
            ReferenceCaptureFrameV2.Final, "15.0", "16.00").Encode();
    }

    private static async Task SendAsync(Stream stream, byte[] exact, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(2));
        await stream.WriteAsync(exact, timeout.Token);
        await stream.FlushAsync(timeout.Token);
    }

    private sealed record StoredExecution(ReferenceAcquireV2 Request, byte[] Bytes);

    private sealed class DeviceReader(Stream stream)
    {
        private readonly byte[] buffer = new byte[4096];
        private readonly byte[] frame = new byte[ReferenceCaptureFrameV2.MaximumBytes];
        private int size;
        private int index;

        public async Task<byte[]?> NextAsync(CancellationToken cancellationToken)
        {
            var count = 0;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            while (count < frame.Length)
            {
                if (index == size)
                {
                    size = await stream.ReadAsync(buffer, timeout.Token);
                    if (size == 0)
                    {
                        return count == 0 ? null : throw new IOException("Synthetic command connection ended mid-frame.");
                    }

                    index = 0;
                }

                if (count == 0)
                {
                    timeout.CancelAfter(TimeSpan.FromSeconds(2));
                }

                var value = buffer[index++];
                frame[count++] = value;
                if (value == (byte)'\n')
                {
                    return frame[..count];
                }
            }

            throw new WireException("SYNTHETIC_COMMAND_FRAME_TOO_LONG");
        }
    }
}
