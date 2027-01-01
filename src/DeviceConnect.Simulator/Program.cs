using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

if (args.Length > 0 && args[0] == "--capture-v2")
{
    return await DeviceConnect.Simulator.CaptureSimulatorV2.RunAsync(args[1..]);
}

var port = 5077;
var scenario = args.Length > 1 ? args[1] : "happy";
var timeoutMilliseconds = 2000;
var maxAttempts = 4;
if (args.Length > 4 ||
    (args.Length > 0 && (!int.TryParse(args[0], NumberStyles.None, CultureInfo.InvariantCulture, out port) ||
        port is < 1 or > 65535)) ||
    (args.Length > 2 && (!int.TryParse(args[2], NumberStyles.None, CultureInfo.InvariantCulture, out timeoutMilliseconds) ||
        timeoutMilliseconds is < 100 or > 30_000)) ||
    (args.Length > 3 && (!int.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out maxAttempts) ||
        maxAttempts is < 1 or > 10)))
{
    return Usage();
}

const string first = "DC1|MID=SIM-0001|CTX=TEST-ORDER-1001|R=15.0|L=16.00\n";
const string second = "DC1|MID=SIM-0002|CTX=TEST-ORDER-1001|R=15.0|L=16.00\n";
(string Frame, string Reply)[] messages = scenario switch
{
    "happy" or "fragmented" or "lost-ack" or "disconnect" => [(first, "ACK|SIM-0001")],
    "coalesced" => [(first, "ACK|SIM-0001"), (second, "ACK|SIM-0002")],
    "repeat" => [(first, "ACK|SIM-0001"), (first, "ACK|SIM-0001"), (second, "ACK|SIM-0002")],
    "collision" => [(first, "ACK|SIM-0001"), (first.Replace("15.0", "17.0"), "NAK|SIM-0001|CONFLICT"),
        (first.Replace("15.0", "17.0"), "NAK|SIM-0001|CONFLICT")],
    "empty-context" => [(first.Replace("TEST-ORDER-1001", ""), "ACK|SIM-0001")],
    "unknown-context" => [(first.Replace("TEST-ORDER-1001", "TEST-UNKNOWN"), "ACK|SIM-0001")],
    "malformed" => [("DC1|MID=invalid|R=10.0\n", "NAK||BAD_FRAME")],
    "oversize" => [(new string('X', 4097) + "\n", "NAK||BAD_FRAME")],
    _ => [],
};
if (messages.Length == 0)
{
    return Usage();
}

using var shutdown = new CancellationTokenSource();
Console.CancelKeyPress += (_, signal) =>
{
    signal.Cancel = true;
    shutdown.Cancel();
};
using var listener = new TcpListener(IPAddress.Loopback, port);
listener.Start();
Console.WriteLine($"Synthetic TCP source listening on 127.0.0.1:{port} ({scenario}).");

try
{
    for (var attempt = 1; attempt <= maxAttempts; attempt++)
    {
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
        wait.CancelAfter(TimeSpan.FromSeconds(30));
        using var peer = await listener.AcceptTcpClientAsync(wait.Token);
        await using var stream = peer.GetStream();
        if (attempt == 1 && scenario is "lost-ack" or "disconnect")
        {
            var sent = scenario == "disconnect" ? first[..(first.Length / 2)] : first;
            await stream.WriteAsync(Encoding.ASCII.GetBytes(sent), shutdown.Token);
            Console.WriteLine(scenario == "disconnect" ? "Disconnected mid-frame." : "Reconnected without consuming the acknowledgement.");
            continue;
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
        deadline.CancelAfter(TimeSpan.FromMilliseconds(timeoutMilliseconds));
        try
        {
            if (scenario == "coalesced")
            {
                var burst = string.Concat(messages.Select(message => message.Frame));
                await stream.WriteAsync(Encoding.ASCII.GetBytes(burst), deadline.Token);
            }

            foreach (var message in messages)
            {
                if (scenario != "coalesced")
                {
                    var bytes = Encoding.ASCII.GetBytes(message.Frame);
                    if (scenario == "fragmented")
                    {
                        await stream.WriteAsync(bytes.AsMemory(0, bytes.Length / 2), deadline.Token);
                        await Task.Delay(TimeSpan.FromMilliseconds(100), deadline.Token);
                        await stream.WriteAsync(bytes.AsMemory(bytes.Length / 2), deadline.Token);
                    }
                    else
                    {
                        await stream.WriteAsync(bytes, deadline.Token);
                    }
                }

                var acknowledgement = await ReadReplyAsync(stream, deadline.Token);
                if (acknowledgement != message.Reply)
                {
                    Console.Error.WriteLine("Unexpected synthetic acknowledgement.");
                    return 1;
                }
            }

            Console.WriteLine($"Verified {messages.Length} synthetic acknowledgement(s).");
            return 0;
        }
        catch (Exception exception) when (!shutdown.IsCancellationRequested &&
            exception is OperationCanceledException or IOException)
        {
            Console.Error.WriteLine($"No complete acknowledgement on attempt {attempt}.");
        }

        await Task.Delay(TimeSpan.FromMilliseconds(Math.Min(100 * (1 << (attempt - 1)), 2000)), shutdown.Token);
    }
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("Stopped while waiting for the synthetic gateway.");
}

return 1;

static int Usage()
{
    Console.Error.WriteLine(
        "Usage: DeviceConnect.Simulator [port] [happy|fragmented|coalesced|repeat|collision|empty-context|unknown-context|malformed|oversize|lost-ack|disconnect] [ackTimeoutMs] [maxAttempts]");
    return 2;
}

static async Task<string> ReadReplyAsync(NetworkStream stream, CancellationToken cancellationToken)
{
    var buffer = new byte[128];
    for (var i = 0; i < buffer.Length; i++)
    {
        if (await stream.ReadAsync(buffer.AsMemory(i, 1), cancellationToken) == 0)
        {
            throw new IOException("The gateway disconnected before acknowledgement.");
        }

        if (buffer[i] == (byte)'\n')
        {
            return Encoding.ASCII.GetString(buffer, 0, i);
        }
    }

    throw new IOException("The acknowledgement exceeded its bound.");
}
