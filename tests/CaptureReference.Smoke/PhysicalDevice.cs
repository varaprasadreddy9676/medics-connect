using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using DeviceConnect.Edge.Ownership;
using Microsoft.Data.Sqlite;

internal sealed class PhysicalDevice(Process process, string database) : IDisposable
{
    public static async Task<PhysicalDevice> StartAsync(string simulator, int port, Guid deviceId, string work, CancellationToken ct)
    {
        var directory = Path.Combine(work, "simulator");
        var info = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
        {
            UseShellExecute = false, RedirectStandardOutput = true,
            ArgumentList = { simulator, "--capture-v2", port.ToString(System.Globalization.CultureInfo.InvariantCulture), deviceId.ToString("D"), directory },
        };
        var child = Process.Start(info) ?? throw new IOException("Could not launch the synthetic simulator.");
        var device = new PhysicalDevice(child, Path.Combine(directory, "reference-capture-device.sqlite"));
        try
        {
            using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
            wait.CancelAfter(TimeSpan.FromSeconds(10));
            var status = await child.StandardOutput.ReadLineAsync(wait.Token);
            if (status != $"Synthetic capture device listening on loopback port {port}.")
                throw new IOException("The synthetic simulator did not open the assigned loopback endpoint.");
            return device;
        }
        catch
        {
            device.Dispose();
            throw;
        }
    }

    public async Task VerifyAsync(Guid command, Guid session, Guid raw, byte[] payload, CancellationToken ct)
    {
        using var sql = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = database, Mode = SqliteOpenMode.ReadOnly, Pooling = false, DefaultTimeout = 2,
        }.ToString());
        await sql.OpenAsync(ct);
        using var lookup = sql.CreateCommand();
        lookup.CommandText = """
            SELECT a.command_id, a.session_id, a.frame, k.raw_id,
                (SELECT count(*) FROM acquisitions), (SELECT count(*) FROM acknowledgements)
            FROM acquisitions a JOIN acknowledgements k ON k.source_id = a.source_id
            """;
        for (var attempt = 0; attempt < 10; attempt++)
        {
            using (var rows = await lookup.ExecuteReaderAsync(ct))
            {
                if (await rows.ReadAsync(ct))
                {
                    if (rows.GetString(0) == command.ToString("D") && rows.GetString(1) == session.ToString("D") &&
                        rows.GetFieldValue<byte[]>(2).AsSpan().SequenceEqual(payload) && rows.GetString(3) == raw.ToString("D") &&
                        rows.GetInt64(4) == 1 && rows.GetInt64(5) == 1 && !await rows.ReadAsync(ct))
                        return;
                    break;
                }
            }
            await Task.Delay(100, ct);
        }
        throw new InvalidDataException("The simulator did not durably record exactly one matching frame and ACK.");
    }

    public void Dispose()
    {
        using (process)
        {
            if (!process.HasExited)
            {
                process.Kill();
                process.WaitForExit(5000);
            }
        }
    }
}

internal sealed class LoopbackSession : IPhysicalOwnershipSession
{
    private readonly TcpClient connection = new(AddressFamily.InterNetwork);
    private readonly Guid id = Guid.NewGuid();
    private readonly int port;
    private readonly string fingerprint;

    public LoopbackSession(int port, string fingerprint, CancellationToken ct)
    {
        this.port = port;
        this.fingerprint = fingerprint;
        try
        {
            connection.ConnectAsync(IPAddress.Loopback, port, ct).AsTask().GetAwaiter().GetResult();
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    public NetworkStream Stream => connection.GetStream();

    public PhysicalObservation Observe()
    {
        var socket = connection.Client;
        var connected = socket.RemoteEndPoint is IPEndPoint endpoint && IPAddress.Loopback.Equals(endpoint.Address) &&
            endpoint.Port == port && (!socket.Poll(0, SelectMode.SelectRead) || socket.Available != 0);
        return new(id, fingerprint, PhysicalAssurance.SyntheticExclusive, connected);
    }

    public void Dispose() => connection.Dispose();
}
