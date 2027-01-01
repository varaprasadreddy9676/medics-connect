using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.LocalStatus;
using DeviceConnect.Workstation;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Edge.WindowsService;

internal sealed class WindowsEdgeWorker(ILogger<WindowsEdgeWorker> logger) : BackgroundService
{
    private readonly object journalAccess = new();
    private EdgeJournal? journal;
    private volatile string effectiveAssignmentFingerprint = "";
    private volatile string configurationState = "CHECKING";
    private volatile string acquisitionState = "INACTIVE";
    private volatile string cloudState = "UNAVAILABLE";
    private volatile string acquisitionIssue = "";
    private volatile string cloudIssue = "";
    private volatile string heartbeatIssue = "";

    protected override async Task ExecuteAsync(CancellationToken shutdown)
    {
        Assignment assignment;
        SyntheticProvisioningPackage? bootstrap = null;
        string effectivePath = Path.Combine(InstallerStorage.DataDirectory, "effective-assignment.zip");
        var settings = InstallerStorage.ConfigDirectory;
        try
        {
            foreach (string file in new[] { "assignment-authority.cer", "assignment.json", "assignment.p7s", "profile-lock.json" })
                InstallerStorage.VerifyConfiguration(Path.Combine(settings, file));
            if (File.Exists(effectivePath))
            {
                InstallerStorage.VerifyEvidence(effectivePath);
                var effective = SyntheticProvisioningPackage.Read(effectivePath);
                assignment = effective.Assignment;
                effectiveAssignmentFingerprint = effective.Fingerprint;
            }
            else if (File.Exists(Path.Combine(settings, "assignment.json")))
            {
                assignment = Assignment.Read(settings);
                effectiveAssignmentFingerprint = "LEGACY_SIGNED_ASSIGNMENT";
            }
            else if (File.Exists(LocalMaintenanceContract.PendingAssignment))
            {
                InstallerStorage.VerifyProvisioningDirectory();
                bootstrap = SyntheticProvisioningPackage.Read(LocalMaintenanceContract.PendingAssignment);
                assignment = bootstrap.Assignment;
            }
            else
            {
                configurationState = "NEEDS_SIGNED_ASSIGNMENT";
                return;
            }
        }
        catch (Exception error) when (error is CryptographicException or IOException or JsonException
            or ArgumentException or UnauthorizedAccessException or InvalidOperationException)
        {
            configurationState = "ASSIGNMENT_REFUSED";
            logger.LogWarning("The signed synthetic assignment failed validation.");
            return;
        }

        EdgeJournal active;
        try
        {
            var data = InstallerStorage.DataDirectory;
            var journalPath = Path.Combine(data, FormattableString.Invariant(
                $"journal-{assignment.AssignmentId:N}-{assignment.Generation}.sqlite"));
            var keyPath = journalPath + ".dpapi";
            foreach (var path in new[] { journalPath, journalPath + "-wal", journalPath + "-shm", keyPath })
                InstallerStorage.VerifyEvidence(path);
            var key = JournalKey.LoadOrCreate(keyPath, journalPath);
            try
            {
                active = new EdgeJournal(journalPath, assignment.Lane, key);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
        catch (Exception error) when (error is CryptographicException or IOException or UnauthorizedAccessException or SqliteException)
        {
            acquisitionIssue = "JOURNAL_UNAVAILABLE";
            configurationState = effectiveAssignmentFingerprint.Length > 0
                ? "BOUND_JOURNAL_UNAVAILABLE" : "ASSIGNMENT_REFUSED";
            logger.LogWarning("The encrypted journal is unavailable.");
            return;
        }

        if (bootstrap is not null)
        {
            try
            {
                bootstrap.SaveAtomically(effectivePath, overwrite: false);
                effectiveAssignmentFingerprint = bootstrap.Fingerprint;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                active.Dispose();
                configurationState = "ASSIGNMENT_REFUSED";
                logger.LogWarning("The synthetic assignment could not be activated.");
                return;
            }
        }

        configurationState = "BOUND";
        lock (journalAccess)
            journal = active;

        using var lease = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        var remaining = assignment.ExpiresAtUtc - DateTimeOffset.UtcNow;
        lease.CancelAfter(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero);
        try
        {
            await Task.WhenAll(AcquireAsync(assignment, active, lease.Token), UploadAsync(assignment, active, lease.Token));
        }
        catch (OperationCanceledException) when (lease.IsCancellationRequested)
        {
        }
        finally
        {
            lock (journalAccess)
            {
                journal = null;
                active.Dispose();
            }
            if (!shutdown.IsCancellationRequested && lease.IsCancellationRequested)
                configurationState = "ASSIGNMENT_EXPIRED";
            acquisitionState = "INACTIVE";
            cloudState = "UNAVAILABLE";
        }
    }

    private async Task AcquireAsync(Assignment assignment, EdgeJournal active, CancellationToken cancellationToken)
    {
        var reconnectSeconds = 1;
        while (!cancellationToken.IsCancellationRequested)
        {
            acquisitionState = "CONNECTING";
            try
            {
                if (assignment.Serial is { } serial)
                {
                    await using var stream = SerialDeviceStream.Open(serial);
                    await RunSessionAsync(stream);
                }
                else if (assignment.TcpPort is { } port)
                {
                    using var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
                    await client.ConnectAsync(IPAddress.Loopback, port, cancellationToken);
                    await RunSessionAsync(client.GetStream());
                }
                reconnectSeconds = 1;
            }
            catch (Exception error) when (error is SocketException or IOException or UnauthorizedAccessException or TimeoutException)
            {
                acquisitionIssue = "DEVICE_CONNECTION_UNAVAILABLE";
            }

            acquisitionState = "RECONNECT_WAIT";
            await Task.Delay(TimeSpan.FromSeconds(reconnectSeconds), cancellationToken);
            reconnectSeconds = Math.Min(reconnectSeconds * 2, 30);
        }

        async Task RunSessionAsync(Stream stream)
        {
            acquisitionState = "SESSION_OPEN";
            acquisitionIssue = "";
            await ReferenceDeviceSession.RunAsync(stream, active, TimeSpan.FromSeconds(2),
                code => acquisitionIssue = code, cancellationToken);
        }
    }

    private async Task UploadAsync(Assignment assignment, EdgeJournal active, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            using var certificate = FindGatewayCertificate(assignment.GatewayCertificateSha256);
            if (certificate is null)
            {
                cloudState = "CLIENT_CERT_UNAVAILABLE";
                await Task.Delay(TimeSpan.FromSeconds(5), cancellationToken);
                continue;
            }

            using var handler = new HttpClientHandler
            {
                AllowAutoRedirect = false,
                ClientCertificateOptions = ClientCertificateOption.Manual,
                CheckCertificateRevocationList = true
            };
            handler.ClientCertificates.Add(certificate);
            using var http = new HttpClient(handler, disposeHandler: false);
            cloudState = "AWAITING_DURABLE_RECEIPT";
            var uploader = new EdgeUploader(http, assignment.CloudOrigin, active);
            var heartbeat = new EdgeHeartbeat(http, assignment.CloudOrigin, active);
            await Task.WhenAll(RunUploadAsync(), heartbeat.RunAsync(
                () => acquisitionState switch
                {
                    "SESSION_OPEN" => "CONNECTED",
                    "CONNECTING" or "RECONNECT_WAIT" => "DISCONNECTED",
                    _ => "UNKNOWN"
                },
                code => heartbeatIssue = code, cancellationToken));
            return;

            async Task RunUploadAsync()
            {
                await uploader.RunAsync(code => cloudIssue = code, cancellationToken);
                cloudState = "UPLOAD_HELD";
            }
        }
    }

    private static X509Certificate2? FindGatewayCertificate(string fingerprint)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        try
        {
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        }
        catch (CryptographicException)
        {
            return null;
        }

        var candidates = store.Certificates;
        X509Certificate2? selected = null;
        try
        {
            var now = DateTime.UtcNow;
            foreach (var candidate in candidates)
            {
                if (candidate.GetCertHashString(HashAlgorithmName.SHA256).Equals(fingerprint, StringComparison.OrdinalIgnoreCase)
                    && candidate.HasPrivateKey && candidate.NotBefore.ToUniversalTime() <= now
                    && candidate.NotAfter.ToUniversalTime() > now
                    && candidate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                        .Any(extension => extension.EnhancedKeyUsages.Cast<Oid>()
                            .Any(oid => oid.Value == "1.3.6.1.5.5.7.3.2")))
                {
                    selected = candidate;
                    return selected;
                }
            }

            return null;
        }
        finally
        {
            foreach (var candidate in candidates)
            {
                if (!ReferenceEquals(candidate, selected))
                    candidate.Dispose();
            }
        }
    }

    public StatusSnapshot GetSnapshot()
    {
        JournalStatus? measurements = null;
        lock (journalAccess)
        {
            try
            {
                if (journal is not null)
                    measurements = journal.GetStatus();
            }
            catch (Exception error) when (error is SqliteException or IOException)
            {
                acquisitionIssue = "JOURNAL_STATUS_UNAVAILABLE";
            }
        }

        var snapshot = new StatusSnapshot
        {
            SampledAtUtc = DateTimeOffset.UtcNow.ToString("O"),
            ServiceVersion = typeof(WindowsEdgeWorker).Assembly.GetName().Version?.ToString() ?? "UNKNOWN",
            ConfigurationState = configurationState,
            EffectiveAssignmentFingerprint = effectiveAssignmentFingerprint,
            AcquisitionState = acquisitionState,
            CloudState = cloudState,
            IssueCode = measurements?.LastErrorCode ?? FirstIssue()
        };
        if (measurements is not null)
        {
            snapshot.PendingRecords = measurements.PendingCount;
            snapshot.PendingBytes = measurements.PendingBytes;
            snapshot.AvailableSpoolBytes = measurements.AvailableSpoolBytes;
            snapshot.LastCloudReceiptAtUtc = measurements.LastReceiptAtUtc ?? "";
            if (measurements.OldestPendingAgeSeconds is { } age)
                snapshot.OldestPendingAgeSeconds = age;
        }
        return snapshot;
    }

    private string FirstIssue()
    {
        if (acquisitionIssue.Length > 0)
            return acquisitionIssue;
        return cloudIssue.Length > 0 ? cloudIssue : heartbeatIssue;
    }
}
