using System.Security.Cryptography;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Capture;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.Ownership;

namespace DeviceConnect.Edge.WindowsService;

internal sealed record WindowsCaptureObservation(Guid Session, Guid? Command, string State, int Version,
    string Evidence, string Issue, DateTimeOffset ObservedAt)
{
    internal static WindowsCaptureObservation Held(string code) =>
        new(Guid.Empty, null, "HELD", 0, "", code, DateTimeOffset.UtcNow);
}

internal static class WindowsCaptureWorkflow
{
    private const string AuthorityFile = "capture-command-authority.cer";

    private static string JournalPath(Assignment assignment) =>
        Path.Combine(InstallerStorage.DataDirectory,
            FormattableString.Invariant($"capture-v2-{assignment.AssignmentId:N}-{assignment.Generation}.sqlite"));

    internal static bool IsConfigured(Assignment assignment) =>
        assignment.CaptureSpool is not null || File.Exists(Path.Combine(InstallerStorage.ConfigDirectory, AuthorityFile)) ||
        File.Exists(JournalPath(assignment)) || File.Exists(JournalPath(assignment) + ".dpapi");

    internal static SyntheticCaptureJournal OpenJournal(Assignment assignment)
    {
        var path = JournalPath(assignment);
        foreach (var file in new[] { path, path + "-wal", path + "-shm", path + ".dpapi" })
            InstallerStorage.VerifyEvidence(file);

        var key = JournalKey.LoadOrCreate(path + ".dpapi", path);
        try
        {
            var limits = assignment.EffectiveCaptureSpool;
            return new SyntheticCaptureJournal(path, assignment.Lane, key, limits.MaximumStoredBytes, limits.MinimumFreeBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    internal static async Task RunAsync(Assignment assignment, WindowsOwnershipBinding binding,
        AuthorizedOwnership ownership, SyntheticCaptureJournal journal, Stream transport, HttpClient http,
        Func<CaptureMaintenanceState> readMaintenance, Action<WindowsCaptureObservation> observe, CancellationToken shutdown)
    {
        var status = WindowsCaptureObservation.Held("CAPTURE_PREFLIGHT") with { State = "VERIFYING_SESSION" };
        observe(status);

        var signer = WindowsOwnershipBinding.LoadAuthority(AuthorityFile, OwnershipAuthorityRole.CaptureCommand);
        if (signer.SignerSha256 == binding.AssignmentSignerSha256 || signer.SignerSha256 == binding.FreshnessSignerSha256)
            throw new CaptureCloudException("CAPTURE_SIGNER_ROLE_NOT_SEPARATE");

        CaptureExecutionCursor? recoveryCursor = null;
        var session = new SyntheticCaptureSession(transport, assignment.DeviceId, ownership.PhysicalSessionId,
            TimeProvider.System);
        var cloud = new WindowsCaptureCloud(http, assignment.CloudOrigin, binding, ownership, signer);

        try
        {
            using (var peerDeadline = Deadline(shutdown))
                await session.VerifyPeerAsync(PermitActive, peerDeadline.Token);
            using (var registration = Deadline(shutdown))
                await cloud.RegisterAsync(registration.Token);
            status = status with { Session = ownership.PhysicalSessionId, State = "READY", Issue = "" };
            Publish();
            var lastRegistration = TimeProvider.System.GetTimestamp();

            while (!shutdown.IsCancellationRequested)
            {
                if (!PermitReceive())
                    throw new CaptureCloudException("CAPTURE_OWNERSHIP_LOST");
                using var network = Deadline(shutdown);
                if (TimeProvider.System.GetElapsedTime(lastRegistration) >= TimeSpan.FromSeconds(12))
                {
                    await cloud.RegisterAsync(network.Token);
                    lastRegistration = TimeProvider.System.GetTimestamp();
                }

                await DrainAsync(network.Token);
                await ReconcileAsync(network.Token);
                if (readMaintenance() != CaptureMaintenanceState.None)
                {
                    status = status with { State = "MAINTENANCE_DRAINING", Issue = "CAPTURE_MAINTENANCE_PENDING" };
                    Publish();
                    // A new session can reconcile an older intent whose EXECUTING response was lost.
                    if (journal.ReadPending() is null)
                        return;
                    continue;
                }
                if (status.State == "MAINTENANCE_DRAINING")
                {
                    status = status with { State = "READY", Issue = "" };
                    Publish();
                }

                var queued = await cloud.QueueAsync(network.Token);
                if (readMaintenance() != CaptureMaintenanceState.None)
                    continue;
                if (queued.Length == 0)
                {
                    var idle = await session.ReceiveIdleAsync(journal, PermitReceive, PermitAck, shutdown);
                    if (idle.Code == "CAPTURE_PEER_DISCONNECTED")
                        throw new CaptureCloudException(idle.Code);
                    if (idle.State is CaptureExecutionDisposition.Held or CaptureExecutionDisposition.Rejected)
                    {
                        status = status with { Issue = idle.Code };
                        Publish();
                    }
                    await Task.Delay(500, shutdown);
                    continue;
                }

                await ExecuteAsync(queued[0], shutdown);
            }
        }
        catch (Exception error) when (!shutdown.IsCancellationRequested &&
            (error is OwnershipRefusedException or IOException or HttpRequestException or JsonException or OperationCanceledException))
        {
            ownership.MarkCloudDisconnected();
            status = status with
            {
                Session = Guid.Empty,
                Issue = error switch
                {
                    CaptureCloudException cloudError => cloudError.Code,
                    OwnershipRefusedException refusal => refusal.Code,
                    _ => "CAPTURE_OPERATIONS_UNAVAILABLE"
                }
            };
            Publish();
        }

        bool PermitActive() => ownership.Permit(AcquisitionOperation.ActiveCaptureCommand).Allowed;
        bool PermitReceive() => ownership.Permit(AcquisitionOperation.Receive).Allowed;
        bool PermitAck(Guid rawId) => ownership.Permit(AcquisitionOperation.AcknowledgeDurableFrame,
            new DurableCaptureCommit(rawId, ownership.AssignmentId, ownership.Generation, ownership.PhysicalSessionId)).Allowed;

        async Task ExecuteAsync(WindowsCaptureCloud.Delivery delivery, CancellationToken cancellationToken)
        {
            var command = cloud.Verify(delivery);
            var version = delivery.Version;
            var state = delivery.State;
            status = status with { Command = command.CommandId, Version = version, State = state, Evidence = "SIGNED_CONTEXT_BOUND", Issue = "" };
            Publish();

            var expiry = DateTimeOffset.Parse(command.RequestedDeadlineUtc, System.Globalization.CultureInfo.InvariantCulture);
            if (DateTimeOffset.UtcNow >= expiry || !PermitActive())
            {
                using var report = Deadline(cancellationToken);
                await MoveAsync("EXPIRED", DateTimeOffset.UtcNow >= expiry ? "DEADLINE_ELAPSED" : "OWNERSHIP_LOST", report.Token);
                return;
            }

            using (var prepare = Deadline(cancellationToken))
            {
                if (state == "REQUESTED")
                    await MoveAsync("ACCEPTED", "OWNERSHIP_VERIFIED", prepare.Token);
                if (state == "ACCEPTED")
                    await MoveAsync("ARMED", "DEVICE_ARMED", prepare.Token);
            }
            if (state != "ARMED")
                return;

            var outcome = await session.AcquireAsync(command, journal, PermitActive, PermitReceive, PermitAck,
                async (executingEventId, token) =>
                {
                    if (!PermitActive())
                        return null;
                    using var executing = Deadline(token);
                    await MoveAsync("EXECUTING", "EXECUTION_RECORDED", executing.Token, executingEventId);
                    return version;
                }, cancellationToken);
            if (outcome.Pending is not null)
            {
                status = status with { Evidence = "FRAME_DURABLE_LOCAL" };
                Publish();
                using var report = Deadline(cancellationToken);
                await DrainAsync(report.Token);
                await ReconcileAsync(report.Token);
            }
            else
            {
                status = status with { Issue = outcome.Code };
                Publish();
                if (state == "ARMED" && outcome.State == CaptureExecutionDisposition.Rejected)
                {
                    using var report = Deadline(cancellationToken);
                    await MoveAsync("FAILED", "ACQUISITION_REFUSED", report.Token);
                }
                else if (state == "EXECUTING")
                {
                    using var report = Deadline(cancellationToken);
                    await ReconcileAsync(report.Token);
                }
            }

            async Task MoveAsync(string next, string reason, CancellationToken token, Guid? journalEventId = null)
            {
                var applied = await cloud.TransitionAsync(command, version, next, reason, token, journalEventId);
                state = applied.State;
                version = applied.Version;
                status = status with { State = state, Version = version };
                Publish();
            }
        }

        async Task DrainAsync(CancellationToken token)
        {
            for (int index = 0; index < 8 && journal.ReadPending() is { } pending; index++)
            {
                var receipt = await cloud.UploadAsync(pending.CommandId, pending.Evidence, token);
                if (!receipt.Matches(pending.Evidence, pending.CommandId) || !journal.RecordReceipt(receipt))
                    throw new CaptureCloudException("CAPTURE_RECEIPT_MISMATCH");
            }
        }

        async Task ReconcileAsync(CancellationToken token)
        {
            // A committed frame with its receipt must settle before reporting ambiguous physical execution.
            if (journal.ReadPending() is not null)
                return;
            var page = journal.ReadExecutionRecoveryPage(ownership.PhysicalSessionId, recoveryCursor);
            foreach (var item in page.Executions)
            {
                var version = item.CloudExecutionVersion;
                if (version is null)
                {
                    // Registration has displaced this older session. Recover a committed EXECUTING
                    // event exactly, or settle a still-armed command with the cloud's expiry event.
                    try
                    {
                        var previous = await cloud.TransitionAsync(item.CommandId, item.DeviceSessionId, 3,
                            "EXECUTING", "EXECUTION_RECORDED", token, item.ExecutingEventId);
                        if (!journal.ConfirmExecuting(item.CommandId, previous.Version))
                            throw new CaptureCloudException("CAPTURE_LOCAL_EXECUTION_NOT_DURABLE");
                        version = previous.Version;
                    }
                    catch (CaptureCloudException error) when (error.Status is System.Net.HttpStatusCode.Conflict or
                        System.Net.HttpStatusCode.NotFound or System.Net.HttpStatusCode.Forbidden)
                    {
                        if (error.Status == System.Net.HttpStatusCode.Conflict && await ExpireUnstartedAsync(item, token))
                            continue;
                        status = status with { Issue = "CAPTURE_PRIOR_EXECUTION_UNVERIFIED" };
                        Publish();
                        continue;
                    }
                }
                var durable = item.HasDurableReceipt;
                var state = durable ? "COMPLETED" : "UNCERTAIN";
                var reason = durable ? "FRAME_DURABLE" : "OUTCOME_UNKNOWN";
                var eventId = durable ? item.CompletionEventId : item.UncertainEventId;
                var receipt = await cloud.TransitionAsync(item.CommandId, item.DeviceSessionId, version.Value, state,
                    reason, token, eventId);
                var stored = durable ? journal.RecordCompletion(item.CommandId) : journal.RecordUncertain(item.CommandId);
                if (!stored)
                    throw new CaptureCloudException("CAPTURE_LOCAL_STATUS_NOT_DURABLE");
                status = status with
                {
                    Command = item.CommandId, State = receipt.State, Version = receipt.Version,
                    Evidence = durable ? "FRAME_DURABLE_CLOUD" : "",
                    Issue = durable ? "" : "OUTCOME_UNKNOWN"
                };
                Publish();
            }
            // A refused prior intent stays durable and is revisited when the scan wraps.
            recoveryCursor = page.Next;
        }

        async Task<bool> ExpireUnstartedAsync(UnfinishedCaptureExecution item, CancellationToken token)
        {
            WindowsCaptureCloud.StatusReply expired;
            try
            {
                expired = await cloud.TransitionAsync(item.CommandId, item.DeviceSessionId, 3,
                    "EXPIRED", "OWNERSHIP_LOST", token);
            }
            catch (CaptureCloudException error) when (error.Status is System.Net.HttpStatusCode.Conflict or
                System.Net.HttpStatusCode.NotFound or System.Net.HttpStatusCode.Forbidden)
            {
                return false;
            }

            if (!journal.RecordExpiredBeforeExecution(item.CommandId))
                throw new CaptureCloudException("CAPTURE_LOCAL_STATUS_NOT_DURABLE");
            status = status with
            {
                Command = item.CommandId, State = expired.State, Version = expired.Version,
                Evidence = "", Issue = ""
            };
            Publish();
            return true;
        }

        void Publish()
        {
            status = status with { ObservedAt = DateTimeOffset.UtcNow };
            observe(status);
        }
    }

    private static CancellationTokenSource Deadline(CancellationToken cancellationToken)
    {
        var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        return deadline;
    }
}
