using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Edge.Capture;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.Core.Transport;
using DeviceConnect.Edge.LocalStatus;
using DeviceConnect.Edge.Ownership;
using DeviceConnect.Edge.WindowsService.Enrollment;
using DeviceConnect.Workstation;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Edge.WindowsService;

internal sealed class WindowsEdgeWorker(ILogger<WindowsEdgeWorker> logger, WindowsEnrollmentService enrollment) : BackgroundService
{
    private readonly object journalAccess = new();
    private EdgeJournal? journal;
    private SyntheticCaptureJournal? captureJournal;
    private volatile string effectiveAssignmentFingerprint = "";
    private volatile string effectiveEnrolledCertificateSha256 = "";
    private volatile string configurationState = "CHECKING";
    private volatile string acquisitionState = "INACTIVE";
    private volatile string cloudState = "UNAVAILABLE";
    private volatile string acquisitionIssue = "";
    private volatile string cloudIssue = "";
    private volatile string heartbeatIssue = "";
    private volatile string ownershipState = "NOT_CONFIGURED";
    private volatile AuthorizedOwnership? activeOwnership;
    private volatile WindowsCaptureObservation? captureStatus;

    protected override async Task ExecuteAsync(CancellationToken shutdown)
    {
        if (await PrepareBindingAsync(shutdown) is not { } prepared)
            return;
        var (assignment, active) = prepared;
        effectiveEnrolledCertificateSha256 = assignment.FacilityId is not null ? assignment.GatewayCertificateSha256 : "";
        configurationState = "BOUND";
        using var lease = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        var remaining = assignment.ExpiresAtUtc - DateTimeOffset.UtcNow;
        lease.CancelAfter(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero);
        try
        {
            var capture = WindowsCaptureWorkflow.IsConfigured(assignment);
            if (!capture)
            {
                lock (journalAccess)
                    journal = active;
            }
            if (assignment.ReadyFile is not null && (capture || !WindowsOwnershipBinding.IsRequired))
            {
                ownershipState = "HELD";
                acquisitionIssue = capture ? "READY_FILE_PASSIVE_ONLY" : "READY_FILE_OWNERSHIP_REQUIRED";
                return;
            }
            if (capture)
            {
                if (!WindowsOwnershipBinding.IsRequired)
                {
                    captureStatus = WindowsCaptureObservation.Held("CAPTURE_OWNERSHIP_REQUIRED");
                    return;
                }

                var previous = active.GetStatus();
                if (previous.PendingCount != 0 || previous.LastReceiptAtUtc is not null)
                {
                    captureStatus = WindowsCaptureObservation.Held("CAPTURE_V1_HISTORY_REQUIRES_NEW_GENERATION");
                    return;
                }
                SyntheticCaptureJournal localCapture;
                try
                {
                    localCapture = WindowsCaptureWorkflow.OpenJournal(assignment);
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or
                    CryptographicException or SqliteException or InvalidDataException)
                {
                    ownershipState = "HELD";
                    captureStatus = WindowsCaptureObservation.Held("CAPTURE_JOURNAL_UNAVAILABLE");
                    return;
                }
                lock (journalAccess)
                    captureJournal = localCapture;
                await AcquireWithOwnershipAsync(assignment, active, lease.Token, localCapture);
            }
            else
            {
                await Task.WhenAll(WindowsOwnershipBinding.IsRequired
                        ? AcquireWithOwnershipAsync(assignment, active, lease.Token)
                        : AcquireAsync(assignment, active, lease.Token),
                    UploadAsync(assignment, active, lease.Token));
            }
        }
        catch (OperationCanceledException) when (lease.IsCancellationRequested)
        {
        }
        finally
        {
            lock (journalAccess)
            {
                journal = null;
                captureJournal?.Dispose();
                captureJournal = null;
                active.Dispose();
            }
            if (!shutdown.IsCancellationRequested && lease.IsCancellationRequested)
                configurationState = "ASSIGNMENT_EXPIRED";
            acquisitionState = "INACTIVE";
            cloudState = "UNAVAILABLE";
        }
    }

    private async Task<(Assignment Assignment, EdgeJournal Journal)?> PrepareBindingAsync(CancellationToken shutdown)
    {
        Assignment assignment;
        SyntheticProvisioningPackage? bootstrap = null;
        SyntheticProvisioningPackage? priorPackage = null;
        var effectivePath = LocalMaintenanceContract.EffectiveAssignment;
        var settings = InstallerStorage.ConfigDirectory;
        using var provisioning = OpenProvisioningLock();
        if (provisioning is null && File.Exists(LocalMaintenanceContract.ProvisioningLock))
        {
            configurationState = "ASSIGNMENT_REFUSED";
            acquisitionIssue = "PROVISIONING_BUSY";
            return null;
        }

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
                if (provisioning is not null && File.Exists(LocalMaintenanceContract.PendingEnrollmentCutover))
                {
                    try
                    {
                        InstallerStorage.VerifyProvisioningDirectory();
                        var staged = SyntheticProvisioningPackage.Read(LocalMaintenanceContract.PendingEnrollmentCutover);
                        if (staged.Fingerprint != effective.Fingerprint)
                        {
                            await WindowsEnrollmentCutover.VerifyAsync(assignment, staged.Assignment, enrollment, shutdown);
                            bootstrap = staged;
                            assignment = staged.Assignment;
                            priorPackage = effective;
                        }
                    }
                    catch (Exception error) when (error is InvalidDataException or IOException or UnauthorizedAccessException or
                        CryptographicException or ArgumentException or InvalidOperationException or JsonException or SqliteException or
                        OwnershipRefusedException or HttpRequestException ||
                        error is OperationCanceledException && !shutdown.IsCancellationRequested)
                    {
                        var reason = error is OwnershipRefusedException refusal ? refusal.Code :
                            error is HttpRequestException or OperationCanceledException ? "OWNERSHIP_PREFLIGHT_UNAVAILABLE" :
                            "ENROLLMENT_CUTOVER_LOCAL_BINDING_REFUSED";
                        logger.LogWarning("ENROLLMENT_CUTOVER_HELD {Reason}", reason);
                    }
                }
            }
            else if (File.Exists(Path.Combine(settings, "assignment.json")))
            {
                assignment = Assignment.Read(settings);
                effectiveAssignmentFingerprint = "LEGACY_SIGNED_ASSIGNMENT";
            }
            else if (File.Exists(LocalMaintenanceContract.PendingAssignment))
            {
                InstallerStorage.VerifyProvisioningDirectory();
                if (provisioning is null)
                    throw new InvalidDataException("The first-run coordination lock is missing.");
                bootstrap = SyntheticProvisioningPackage.Read(LocalMaintenanceContract.PendingAssignment);
                assignment = bootstrap.Assignment;

            }
            else
            {
                configurationState = "NEEDS_SIGNED_ASSIGNMENT";
                return null;
            }

            if (bootstrap is not null || assignment.FacilityId is not null)
            {
                using var certificate = OpenGatewayCertificate(assignment);
                if (certificate is null || !CanUsePrivateKey(certificate))
                {
                    cloudState = "CLIENT_CERT_UNAVAILABLE";
                    configurationState = "ASSIGNMENT_REFUSED";
                    return null;
                }
            }
        }
        catch (Exception error) when (error is CryptographicException or IOException or JsonException
            or ArgumentException or UnauthorizedAccessException or InvalidOperationException or InvalidDataException)
        {
            configurationState = "ASSIGNMENT_REFUSED";
            logger.LogWarning("The signed synthetic assignment failed validation.");
            return null;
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
            return null;
        }

        if (bootstrap is not null)
        {
            try
            {
                if (priorPackage is not null)
                {
                    var retained = Path.Combine(InstallerStorage.DataDirectory, $"assignment-before-renewal-{priorPackage.Fingerprint}.zip");
                    InstallerStorage.VerifyEvidence(retained);
                    if (!File.Exists(retained))
                        priorPackage.SaveAtomically(retained, overwrite: false);
                    if (SyntheticProvisioningPackage.PendingFingerprint(retained) != priorPackage.Fingerprint)
                        throw new InvalidDataException("The preserved prior package could not be verified.");
                }
                bootstrap.SaveAtomically(effectivePath, overwrite: priorPackage is not null,
                    protect: InstallerStorage.GrantBindingFileVisibility);
                effectiveAssignmentFingerprint = bootstrap.Fingerprint;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                active.Dispose();
                configurationState = "ASSIGNMENT_REFUSED";
                logger.LogWarning("The synthetic assignment could not be activated.");
                return null;
            }
        }

        if (provisioning is not null && effectiveAssignmentFingerprint.Length == 64)
        {
            try
            {
                if (SyntheticProvisioningPackage.PendingFingerprint() == effectiveAssignmentFingerprint)
                    File.Delete(LocalMaintenanceContract.PendingAssignment);
                if (SyntheticProvisioningPackage.PendingFingerprint(LocalMaintenanceContract.PendingEnrollmentCutover) ==
                    effectiveAssignmentFingerprint)
                    File.Delete(LocalMaintenanceContract.PendingEnrollmentCutover);
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                logger.LogWarning("The effective package was retained and its pending copy could not be cleaned up.");
            }
        }

        return (assignment, active);
    }

    private static FileStream? OpenProvisioningLock()
    {
        try
        {
            if ((File.GetAttributes(LocalMaintenanceContract.ProvisioningLock) & FileAttributes.ReparsePoint) != 0)
                return null;
            return new FileStream(LocalMaintenanceContract.ProvisioningLock, FileMode.Open, FileAccess.Read, FileShare.None);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static bool CanUsePrivateKey(X509Certificate2 certificate)
    {
        // A store record can advertise a key the service token cannot open or use.
        Span<byte> challenge = stackalloc byte[32];
        RandomNumberGenerator.Fill(challenge);
        try
        {
            using var rsa = certificate.GetRSAPrivateKey();
            if (rsa is not null)
            {
                var signature = rsa.SignData(challenge, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                return rsa.VerifyData(challenge, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }

            using var ecdsa = certificate.GetECDsaPrivateKey();
            return ecdsa is not null &&
                ecdsa.VerifyData(challenge, ecdsa.SignData(challenge, HashAlgorithmName.SHA256), HashAlgorithmName.SHA256);
        }
        catch (Exception error) when (error is CryptographicException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private async Task AcquireAsync(Assignment assignment, EdgeJournal active, CancellationToken cancellationToken)
    {
        ownershipState = "LEGACY_V1";
        var reconnectSeconds = 1;
        while (!cancellationToken.IsCancellationRequested)
        {
            acquisitionState = "CONNECTING";
            try
            {
                InstallerStorage.VerifyEvidence(Path.Combine(InstallerStorage.DataDirectory,
                    WindowsOwnershipBinding.TransportFingerprint(assignment) + ".lock"));
                using var physicalLock = ProcessHeldDeviceLock.Acquire(InstallerStorage.DataDirectory,
                    WindowsOwnershipBinding.TransportFingerprint(assignment));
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
            catch (OwnershipRefusedException refusal)
            {
                acquisitionIssue = refusal.Code;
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

    private async Task AcquireWithOwnershipAsync(Assignment assignment, EdgeJournal journal,
        CancellationToken shutdown, SyntheticCaptureJournal? localCapture = null)
    {
        var capture = localCapture is not null;
        ownershipState = "WAITING_FOR_FRESHNESS";
        while (!shutdown.IsCancellationRequested)
        {
            try
            {
                var maintenance = localCapture is null ? CaptureMaintenanceState.None : ReadMaintenance();
                if (localCapture is not null && maintenance != CaptureMaintenanceState.None && !localCapture.HasUnsettledWork())
                {
                    ownershipState = "HELD";
                    acquisitionState = "MAINTENANCE_HELD";
                    acquisitionIssue = maintenance == CaptureMaintenanceState.Held
                        ? "CAPTURE_MAINTENANCE_HOLD" : "CAPTURE_MAINTENANCE_INVALID";
                    captureStatus = WindowsCaptureObservation.Held(acquisitionIssue) with { State = acquisitionState };
                    await Task.Delay(TimeSpan.FromSeconds(1), shutdown);
                    continue;
                }

                using var binding = WindowsOwnershipBinding.Load(assignment, enrollment.ApprovedRotation(assignment));
                using var cert = OpenGatewayCertificate(assignment);
                if (cert is null || !CanUsePrivateKey(cert))
                    throw new OwnershipRefusedException("OWNERSHIP_CLIENT_KEY_UNAVAILABLE");

                using var handler = WindowsGatewayTls.CreateHandler(assignment, cert, useProxy: false);
                using var http = new HttpClient(handler, disposeHandler: false);
                var (ownership, stream, inbox) = await binding.OpenAsync(assignment, http, shutdown);
                using (ownership)
                using (var sessionLifetime = CancellationTokenSource.CreateLinkedTokenSource(shutdown))
                {
                    activeOwnership = ownership;
                    ownershipState = "AUTHORIZED_SYNTHETIC";
                    acquisitionState = "SESSION_OPEN";
                    acquisitionIssue = "";

                    var monitor = WatchLeaseAsync(sessionLifetime.Token);
                    try
                    {
                        if (localCapture is not null)
                        {
                            await WindowsCaptureWorkflow.RunAsync(assignment, binding, ownership, localCapture, stream!, http,
                                ReadMaintenance, update => captureStatus = update, sessionLifetime.Token);
                        }
                        else if (inbox is not null && assignment.ReadyFile is { } ready)
                        {
                            var fileSession = new ReferenceReadyFileSession(inbox, journal, ownership.PhysicalSessionId,
                                () => Permit(AcquisitionOperation.Receive));
                            await WindowsReadyInboxOwnership.RunAsync(fileSession, ready.ArtifactId,
                                () => Permit(AcquisitionOperation.Receive), code => acquisitionIssue = code, sessionLifetime.Token);
                        }
                        else
                        {
                            await ReferenceDeviceSession.RunAsync(stream!, journal, TimeSpan.FromSeconds(2),
                            code => acquisitionIssue = code, sessionLifetime.Token, ownership.PhysicalSessionId,
                            () => Permit(AcquisitionOperation.Receive),
                            raw => Permit(AcquisitionOperation.AcknowledgeDurableFrame,
                                new DurableCaptureCommit(raw, ownership.AssignmentId, ownership.Generation,
                                    ownership.PhysicalSessionId)));
                        }
                    }
                    catch (CaptureCloudException error)
                    {
                        captureStatus = WindowsCaptureObservation.Held(error.Code);
                    }
                    catch (Exception error) when (!shutdown.IsCancellationRequested &&
                        (error is ObjectDisposedException or IOException or SocketException or OperationCanceledException))
                    {
                        if (acquisitionIssue.Length == 0)
                            acquisitionIssue = "OWNERSHIP_TRANSPORT_CLOSED";
                    }
                    finally
                    {
                        activeOwnership = null;
                        if (capture && captureStatus is { } previous)
                            captureStatus = previous with { Session = Guid.Empty };
                        await sessionLifetime.CancelAsync();
                        await monitor;
                    }

                    bool Permit(AcquisitionOperation operation, DurableCaptureCommit? commit = null)
                    {
                        var permit = ownership.Permit(operation, commit);
                        if (permit.Allowed)
                            return true;
                        ownershipState = "HELD";
                        acquisitionIssue = permit.Reason;
                        return false;
                    }

                    async Task WatchLeaseAsync(CancellationToken cancellation)
                    {
                        try
                        {
                            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
                            while (await timer.WaitForNextTickAsync(cancellation))
                            {
                                if (!Permit(AcquisitionOperation.Receive))
                                    return;
                            }
                        }
                        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
                        {
                        }
                    }
                }
            }
            catch (OwnershipRefusedException refusal)
            {
                ownershipState = "HELD";
                acquisitionIssue = refusal.Code;
                if (capture)
                    captureStatus = WindowsCaptureObservation.Held(refusal.Code);
            }
            catch (HttpRequestException error) when (error.HttpRequestError == HttpRequestError.SecureConnectionError &&
                !shutdown.IsCancellationRequested)
            {
                ownershipState = "HELD";
                acquisitionIssue = "OWNERSHIP_CLOUD_TLS_REFUSED";
                if (capture)
                    captureStatus = WindowsCaptureObservation.Held(acquisitionIssue);
            }
            catch (Exception error) when (!shutdown.IsCancellationRequested && (error is HttpRequestException or OperationCanceledException))
            {
                ownershipState = "HELD";
                acquisitionIssue = "OWNERSHIP_FRESHNESS_UNAVAILABLE";
                if (capture)
                    captureStatus = WindowsCaptureObservation.Held(acquisitionIssue);
            }
            catch (Exception error) when (error is IOException or InvalidDataException or FormatException or JsonException
                or CryptographicException or SqliteException or UnauthorizedAccessException or SocketException)
            {
                ownershipState = "HELD";
                acquisitionIssue = "OWNERSHIP_CONFIG_OR_TRANSPORT_UNAVAILABLE";
                if (capture)
                    captureStatus = WindowsCaptureObservation.Held(acquisitionIssue);
            }

            acquisitionState = "RECONNECT_WAIT";
            if (ownershipState == "AUTHORIZED_SYNTHETIC")
                ownershipState = "WAITING_FOR_FRESHNESS";
            await Task.Delay(TimeSpan.FromSeconds(5), shutdown);
        }

        CaptureMaintenanceState ReadMaintenance() => WindowsCaptureMaintenance.Read(effectiveAssignmentFingerprint);
    }

    private async Task UploadAsync(Assignment assignment, EdgeJournal active, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            using var certificate = OpenGatewayCertificate(assignment);
            if (certificate is null)
            {
                cloudState = "CLIENT_CERT_UNAVAILABLE";
                await Task.Delay(TimeSpan.FromSeconds(5), cancellationToken);
                continue;
            }

            using var handler = WindowsGatewayTls.CreateHandler(assignment, certificate, useProxy: true);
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
                code =>
                {
                    heartbeatIssue = code;
                    activeOwnership?.MarkCloudDisconnected();
                }, cancellationToken));
            return;

            async Task RunUploadAsync()
            {
                await uploader.RunAsync(code =>
                {
                    cloudIssue = code;
                    if (code is "AUTHORIZATION_DENIED" or "GATEWAY_REVOKED" or "ASSIGNMENT_INACTIVE"
                        or "GATEWAY_UNAUTHORIZED" or "INVALID_IDENTITY" or "ASSIGNMENT_FORBIDDEN" or "FENCE_STALE")
                        activeOwnership?.MarkTrustRevoked();
                    else
                        activeOwnership?.MarkCloudDisconnected();
                }, cancellationToken);
                cloudState = "UPLOAD_HELD";
            }
        }
    }

    private X509Certificate2? OpenGatewayCertificate(Assignment assignment)
    {
        if (assignment.FacilityId is null)
            return FindGatewayCertificate(assignment.GatewayCertificateSha256);

        try { return enrollment.OpenForApprovedAssignment(assignment); }
        catch (Exception error) when (error is IOException or InvalidDataException or CryptographicException or
            UnauthorizedAccessException or JsonException or ArgumentException)
        {
            return null;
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
                measurements = captureJournal?.GetStatus() ?? journal?.GetStatus();
            }
            catch (Exception error) when (error is SqliteException or IOException)
            {
                acquisitionIssue = "JOURNAL_STATUS_UNAVAILABLE";
            }
        }

        var observation = captureStatus;
        var snapshot = new StatusSnapshot
        {
            SampledAtUtc = DateTimeOffset.UtcNow.ToString("O"),
            ServiceVersion = typeof(WindowsEdgeWorker).Assembly.GetName().Version?.ToString() ?? "UNKNOWN",
            ConfigurationState = configurationState,
            EffectiveAssignmentFingerprint = effectiveAssignmentFingerprint,
            EffectiveEnrolledCertificateSha256 = effectiveEnrolledCertificateSha256,
            AcquisitionState = acquisitionState,
            OwnershipState = ownershipState,
            CaptureSessionId = observation is { Session: var session } && session != Guid.Empty ? session.ToString("D") : "",
            CaptureCommandId = observation?.Command?.ToString("D") ?? "",
            CaptureState = observation?.State ?? "",
            CaptureCommandVersion = observation?.Version ?? 0,
            CaptureEvidenceState = observation?.Evidence ?? "",
            CaptureObservedAtUtc = observation?.ObservedAt.ToString("O") ?? "",
            CaptureIssueCode = observation?.Issue ?? "",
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
            if (measurements.CaptureAttention is { } attention)
            {
                snapshot.UnsettledCaptureCommands = attention.UnsettledCommands;
                snapshot.UncertainCaptureCommands = attention.UncertainCommands;
                snapshot.HeldCaptureFrames = attention.HeldFrames;
            }
        }
        return snapshot;
    }

    public StatusSnapshot GetCaptureCheckpoint(string assignment, CancellationToken token)
    {
        lock (journalAccess)
        {
            var before = GetSnapshot();
            if (captureJournal is null ||
                WindowsMaintenanceReadiness.Observe(before, assignment, DateTimeOffset.UtcNow).Outcome != "DRAIN_OBSERVED" ||
                WindowsCaptureMaintenance.Read(assignment) != CaptureMaintenanceState.Held)
                return before;

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(4));
            try
            {
                var digest = captureJournal.CaptureCheckpointSha256(deadline.Token);
                var after = GetSnapshot();
                if (WindowsMaintenanceReadiness.Observe(after, assignment, DateTimeOffset.UtcNow).Outcome == "DRAIN_OBSERVED" &&
                    WindowsCaptureMaintenance.Read(assignment) == CaptureMaintenanceState.Held)
                    after.CaptureJournalCheckpointSha256 = digest;
                return after;
            }
            catch (Exception error) when (error is SqliteException or IOException or InvalidDataException or OperationCanceledException)
            {
                return before;
            }
        }
    }

    private string FirstIssue()
    {
        if (acquisitionIssue.Length > 0)
            return acquisitionIssue;
        return cloudIssue.Length > 0 ? cloudIssue : heartbeatIssue;
    }
}
