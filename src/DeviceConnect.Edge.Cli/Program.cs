using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Edge.Core;

internal static class Program
{
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode PrivateDirectory = PrivateFile | UnixFileMode.UserExecute;

    public static async Task<int> Main(string[] args)
    {
        if (OperatingSystem.IsWindows() || args.Length != 3 || args[0] != "--synthetic")
        {
            Console.Error.WriteLine("Usage on macOS/Linux: DeviceConnect.Edge.Cli --synthetic <config-directory> <private-state-directory>");
            return 2;
        }

        var startupPhase = "ASSIGNMENT_INVALID";
        try
        {
            var config = Path.GetFullPath(args[1]);
            var state = Path.GetFullPath(args[2]);
            RequireProtectedPath(config, UnixFileMode.GroupWrite | UnixFileMode.OtherWrite);
            var assignment = Assignment.Read(config);
            if (assignment.TcpPort is null || !assignment.CloudOrigin.IsLoopback)
            {
                throw new InvalidDataException("The portable reference gateway accepts a loopback TCP source and cloud origin.");
            }

            startupPhase = "CLIENT_CERTIFICATE_INVALID";
            var clientCertificatePath = Path.Combine(config, "gateway-client.pfx");
            RequireProtectedPath(clientCertificatePath, ~PrivateFile);
            using var clientCertificate = X509CertificateLoader.LoadPkcs12FromFile(clientCertificatePath,
                Environment.GetEnvironmentVariable("DEVICE_CONNECT_DEV_PFX_PASSWORD"),
                OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet);
            if (!clientCertificate.HasPrivateKey || !CryptographicOperations.FixedTimeEquals(
                clientCertificate.GetCertHash(HashAlgorithmName.SHA256), Convert.FromHexString(assignment.GatewayCertificateSha256)))
            {
                throw new CryptographicException("The portable gateway certificate does not match the signed assignment.");
            }

            using var cloudRoot = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(config, "cloud-root.cer"));
            using var http = CreateClient(clientCertificate, cloudRoot);

            startupPhase = "STATE_UNAVAILABLE";
            Directory.CreateDirectory(state, PrivateDirectory);
            RequireProtectedPath(state, ~PrivateDirectory);
            var leasePath = Path.Combine(state, "gateway.lock");
            if (File.Exists(leasePath))
            {
                RequireProtectedPath(leasePath, ~PrivateFile);
            }

            using var lease = new FileStream(leasePath, new FileStreamOptions
            {
                Mode = FileMode.OpenOrCreate,
                Access = FileAccess.ReadWrite,
                Share = FileShare.None,
                UnixCreateMode = PrivateFile,
            });
            var journalPath = Path.Combine(state, FormattableString.Invariant(
                $"journal-{assignment.AssignmentId:N}-{assignment.Generation}.sqlite"));
            var key = ReadOrCreateKey(state);
            EdgeJournal journal;
            try
            {
                journal = new EdgeJournal(journalPath, assignment.Lane, key);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }

            using (journal)
            {
                startupPhase = "EDGE_RUNTIME_FAILURE";
                using var shutdown = new CancellationTokenSource();
                using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, signal =>
                {
                    signal.Cancel = true;
                    shutdown.Cancel();
                });
                using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, signal =>
                {
                    signal.Cancel = true;
                    shutdown.Cancel();
                });

                var untilExpiry = assignment.ExpiresAtUtc - DateTimeOffset.UtcNow;
                shutdown.CancelAfter(untilExpiry > TimeSpan.Zero ? untilExpiry : TimeSpan.Zero);
                Console.WriteLine("Synthetic edge gateway active.");
                var observation = new ConnectionObservation();
                var capture = CaptureAsync(assignment.TcpPort.Value, journal, observation, shutdown.Token);
                var upload = new EdgeUploader(http, assignment.CloudOrigin, journal).RunAsync(Report, shutdown.Token);
                var heartbeat = new EdgeHeartbeat(http, assignment.CloudOrigin, journal)
                    .RunAsync(() => observation.State, Report, shutdown.Token);
                try
                {
                    var completed = await Task.WhenAny(capture, upload, heartbeat);
                    await completed;
                    await capture;
                }
                catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
                {
                }
                finally
                {
                    await shutdown.CancelAsync();
                    try
                    {
                        await Task.WhenAll(capture, upload, heartbeat);
                    }
                    catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
                    {
                    }
                }

                if (DateTimeOffset.UtcNow >= assignment.ExpiresAtUtc)
                {
                    Report("ASSIGNMENT_EXPIRED");
                    return 1;
                }
            }

            return 0;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or
            CryptographicException or JsonException or ArgumentException or FormatException or Microsoft.Data.Sqlite.SqliteException)
        {
            Report(startupPhase);
            return 1;
        }
    }

    private static HttpClient CreateClient(X509Certificate2 client, X509Certificate2 cloudRoot)
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true,
        };
        policy.CustomTrustStore.Add(cloudRoot);
        policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        return new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ClientCertificates = [client],
                CertificateChainPolicy = policy,
            },
        });
    }

    private static async Task CaptureAsync(
        int port, EdgeJournal journal, ConnectionObservation observation, CancellationToken shutdown)
    {
        var retries = 0;
        while (true)
        {
            shutdown.ThrowIfCancellationRequested();
            using var client = new TcpClient(AddressFamily.InterNetwork);
            try
            {
                await client.ConnectAsync(IPAddress.Loopback, port, shutdown);
                observation.State = "CONNECTED";
                retries = 0;
                await using var stream = client.GetStream();
                await ReferenceDeviceSession.RunAsync(stream, journal, TimeSpan.FromSeconds(2), Report, shutdown);
            }
            catch (Exception exception) when (exception is SocketException or IOException)
            {
                if (retries == 0)
                {
                    Report("DEVICE_DISCONNECTED");
                }
            }

            observation.State = "DISCONNECTED";
            var delay = TimeSpan.FromMilliseconds(Math.Min(250 * (1 << retries), 4_000));
            await Task.Delay(delay, shutdown);
            retries = Math.Min(retries + 1, 4);
        }
    }

    [UnsupportedOSPlatform("windows")]
    private static byte[] ReadOrCreateKey(string state)
    {
        var keyPath = Path.Combine(state, "synthetic-data.key");
        if (File.Exists(keyPath))
        {
            RequireProtectedPath(keyPath, ~PrivateFile);
            using var file = new FileStream(keyPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (file.Length != 32)
            {
                throw new InvalidDataException("Synthetic key file has the wrong length.");
            }

            var key = new byte[32];
            file.ReadExactly(key);
            return key;
        }

        if (Directory.EnumerateFileSystemEntries(state, "journal-*").Any())
        {
            throw new InvalidDataException("A prior journal cannot be opened without its key.");
        }

        var fresh = RandomNumberGenerator.GetBytes(32);
        try
        {
            using var keyFile = new FileStream(keyPath, new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                UnixCreateMode = PrivateFile,
            });
            keyFile.Write(fresh);
            keyFile.Flush(flushToDisk: true);
            return fresh;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(fresh);
            throw;
        }
    }

    [UnsupportedOSPlatform("windows")]
    private static void RequireProtectedPath(string path, UnixFileMode forbidden)
    {
        if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint) || (File.GetUnixFileMode(path) & forbidden) != 0)
        {
            throw new UnauthorizedAccessException("Synthetic configuration or state permissions are unsafe.");
        }
    }

    private static void Report(string code) => Console.Error.WriteLine(code);

    private sealed class ConnectionObservation
    {
        public volatile string State = "UNKNOWN";
    }
}
