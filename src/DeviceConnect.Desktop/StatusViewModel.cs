using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using DeviceConnect.Edge.LocalStatus;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.Win32;
using StatusService = DeviceConnect.Edge.LocalStatus.LocalStatus;

namespace DeviceConnect.Desktop;

internal sealed partial class StatusViewModel : ObservableObject, IDisposable
{
    private const string Unmeasured = "Unavailable";
    private const string ClientCertificateRecovery = "The client certificate for this assignment is unavailable. " +
        "Ask a Windows administrator to verify the approved certificate and Edge’s access to its private key, then restart Edge.";
    private readonly GrpcChannel channel = StatusPipeClient.Connect();
    private readonly bool authorizedOperator = IsWindowsOperator();
    private DateTimeOffset? lastValidSample;
    private ServiceControllerStatus? observedState;
    private StatusSnapshot? latestSnapshot;
    private string? knownEffectiveBinding;
    private DateTimeOffset? lastScmCheck;
    private double? localRpcMs;

    [ObservableProperty]
    public partial string ServiceStatus { get; private set; } = "Checking Windows service";
    [ObservableProperty]
    public partial string StatusDetail { get; private set; } = "Reading local status.";
    [ObservableProperty]
    public partial string Sample { get; private set; } = "Waiting for a service sample";
    [ObservableProperty]
    public partial string SampleDetails { get; private set; } = "No current authenticated service sample.";
    [ObservableProperty]
    public partial string Configuration { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial string Acquisition { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial string OwnershipStatus { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial bool HasCaptureStatus { get; private set; }
    [ObservableProperty]
    public partial string CaptureStatus { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial string CaptureEvidence { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial string CaptureSession { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial string CaptureAttention { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial string Cloud { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial string LastReceipt { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial string PendingRecords { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial string PendingPayload { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial string RemainingCapacity { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial string LocalResponse { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial string BindingStatus { get; private set; } = "Effective assignment verification unavailable.";
    [ObservableProperty]
    public partial string MaintenanceStatus { get; private set; } = "No maintenance request has been recorded.";
    [ObservableProperty]
    public partial string MaintenanceAccess { get; private set; } = "Checking Windows maintenance access.";
    [ObservableProperty]
    public partial bool CanStart { get; private set; }
    [ObservableProperty]
    public partial bool CanStopOrRestart { get; private set; }

    public StatusViewModel()
    {
        MaintenanceAccess = authorizedOperator
            ? "Windows permissions govern service maintenance."
            : "Your account needs the Device Connect Service Operators Windows role for maintenance.";
        ReadMaintenance();
    }

    [RelayCommand]
    private async Task Refresh(string? trigger, CancellationToken cancellationToken)
    {
        try
        {
            var scm = ObserveScmAsync(cancellationToken);
            var local = ObserveIpcAsync(cancellationToken);
            await Task.WhenAll(scm, local);
            var observation = await scm;
            observedState = observation.State;
            lastScmCheck = observation.SampledAt;
            var capture = await local;
            latestSnapshot = capture?.Snapshot;
            localRpcMs = capture?.ElapsedMs;
            LocalResponse = capture is null ? Unmeasured : $"{capture.ElapsedMs:N0} ms local round trip";

            if (capture is not null)
                Apply(capture.Snapshot, trigger == "manual");
            else
                ApplyOffline(observation);

            if (latestSnapshot is { EffectiveAssignmentFingerprint.Length: > 0 } effective)
            {
                knownEffectiveBinding = effective.EffectiveAssignmentFingerprint;
                BindingStatus = effective.EffectiveAssignmentFingerprint == "LEGACY_SIGNED_ASSIGNMENT"
                    ? "Effective binding · Administrator-provisioned signed assignment"
                    : $"Effective package · {effective.EffectiveAssignmentFingerprint}";
            }
            else if (latestSnapshot is { ConfigurationState: "ASSIGNMENT_REFUSED", CloudState: "CLIENT_CERT_UNAVAILABLE" })
            {
                BindingStatus = ClientCertificateRecovery;
            }
            else if (capture is not null)
            {
                BindingStatus = "The service has not verified an effective first-run binding.";
            }
            else if (BindingStatus.StartsWith("Effective", StringComparison.Ordinal))
            {
                BindingStatus = "Last observed " + BindingStatus.ToLowerInvariant();
            }
            else if (BindingStatus == ClientCertificateRecovery)
            {
                BindingStatus = "Effective assignment verification unavailable.";
            }

            ReadMaintenance();
        }
        catch (Exception error) when (cancellationToken.IsCancellationRequested &&
            error is OperationCanceledException or ObjectDisposedException)
        {
        }
    }

    private async Task<IpcObservation?> ObserveIpcAsync(CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        try
        {
            var client = new StatusService.LocalStatusClient(channel);
            var snapshot = await client.GetSnapshotAsync(new SnapshotRequest(),
                deadline: DateTime.UtcNow.AddSeconds(2), cancellationToken: cancellationToken).ResponseAsync;
            return new(snapshot, stopwatch.Elapsed.TotalMilliseconds);
        }
        catch (RpcException)
        {
            return null;
        }
    }

    private static async Task<ScmObservation> ObserveScmAsync(CancellationToken cancellationToken)
    {
        try
        {
            var state = await Task.Run(() =>
            {
                using var service = new ServiceController(StatusPipeClient.ServiceName, ".");
                return service.Status;
            }, cancellationToken).WaitAsync(TimeSpan.FromSeconds(2), cancellationToken);
            return new(state, false, DateTimeOffset.UtcNow);
        }
        catch (InvalidOperationException exception) when (exception.InnerException is Win32Exception { NativeErrorCode: 1060 })
        {
            return new(null, true, DateTimeOffset.UtcNow);
        }
        catch (Exception exception) when (exception is InvalidOperationException or Win32Exception or System.TimeoutException)
        {
            return new(null, false, DateTimeOffset.UtcNow);
        }
    }

    private void Apply(StatusSnapshot snapshot, bool manual)
    {
        lastValidSample = ParseTime(snapshot.SampledAtUtc);
        ServiceStatus = "Local service reachable";
        StatusDetail = snapshot.IssueCode.Length == 0
            ? $"Authenticated local status · Service {snapshot.ServiceVersion}"
            : $"Local issue · {snapshot.IssueCode.Replace('_', ' ')}";
        Sample = lastValidSample is { } created
            ? $"Sampled at {created.ToLocalTime().ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture)}"
            : "Sample time unavailable";
        SampleDetails = lastValidSample is { } verified
            ? $"{(manual ? "On-demand" : "Automatic")} authenticated sample at {verified.ToString("O", CultureInfo.InvariantCulture)}"
            : "No current authenticated service sample.";
        Configuration = snapshot.ConfigurationState switch
        {
            "BOUND" => "Signed synthetic assignment",
            "BOUND_JOURNAL_UNAVAILABLE" => "Signed assignment · Journal unavailable",
            "NEEDS_SIGNED_ASSIGNMENT" => "Assignment needed",
            "ASSIGNMENT_REFUSED" => "Assignment refused",
            "ASSIGNMENT_EXPIRED" => "Assignment expired",
            "CHECKING" => "Checking assignment",
            _ => Unmeasured
        };
        Acquisition = snapshot.AcquisitionState switch
        {
            "SESSION_OPEN" => "Session open",
            "CONNECTING" => "Connecting",
            "RECONNECT_WAIT" => "Waiting to reconnect",
            "INACTIVE" => "Inactive",
            _ => Unmeasured
        };
        OwnershipStatus = snapshot.OwnershipState switch
        {
            "LEGACY_V1" => "Legacy V1 acquisition",
            "WAITING_FOR_FRESHNESS" => "Waiting for renewed ownership",
            "AUTHORIZED_SYNTHETIC" => "Synthetic session authorized",
            "HELD" => "Ownership held",
            _ => Unmeasured
        };
        var hasAttentionCounts = snapshot.HasUnsettledCaptureCommands &&
            snapshot.HasUncertainCaptureCommands && snapshot.HasHeldCaptureFrames;
        HasCaptureStatus = snapshot.CaptureState.Length > 0 || hasAttentionCounts;
        CaptureStatus = snapshot.CaptureCommandId.Length > 0
            ? $"{snapshot.CaptureState} · revision {snapshot.CaptureCommandVersion}\nCommand {snapshot.CaptureCommandId}"
            : snapshot.CaptureState.Length > 0 ? snapshot.CaptureState : "Waiting for capture session";
        CaptureAttention = hasAttentionCounts
            ? $"{snapshot.UnsettledCaptureCommands:N0} commands awaiting reconciliation · " +
                $"{snapshot.UncertainCaptureCommands:N0} uncertain outcomes · {snapshot.HeldCaptureFrames:N0} held frames"
            : Unmeasured;
        CaptureSession = snapshot.CaptureSessionId.Length > 0
            ? $"Authorized session {snapshot.CaptureSessionId}"
            : "No registered capture session";
        CaptureEvidence = snapshot.CaptureEvidenceState switch
        {
            "SIGNED_CONTEXT_BOUND" => "The command is bound to an exact signed issuance.",
            "FRAME_DURABLE_LOCAL" => "Correlated evidence is stored locally. Cloud receipt is pending.",
            "FRAME_DURABLE_CLOUD" => "Cloud accepted the exact correlated evidence.",
            _ => "No correlated evidence observed."
        };
        if (snapshot.CaptureIssueCode.Length > 0)
            CaptureEvidence += $" · {snapshot.CaptureIssueCode.Replace('_', ' ')}";
        Cloud = snapshot.CloudState switch
        {
            "CLIENT_CERT_UNAVAILABLE" => "Client certificate unavailable",
            "AWAITING_DURABLE_RECEIPT" => "Waiting for cloud receipt",
            "UPLOAD_HELD" => "Upload held",
            _ => Unmeasured
        };
        LastReceipt = ParseTime(snapshot.LastCloudReceiptAtUtc) is { } receipt
            ? DisplayTime(receipt)
            : snapshot.HasPendingRecords ? "None observed" : Unmeasured;
        PendingRecords = snapshot.HasPendingRecords ? snapshot.PendingRecords.ToString("N0") : Unmeasured;
        PendingPayload = snapshot.HasPendingBytes ? DisplayBytes(snapshot.PendingBytes) : Unmeasured;
        RemainingCapacity = snapshot.HasAvailableSpoolBytes ? DisplayBytes(snapshot.AvailableSpoolBytes) : Unmeasured;
    }

    private void ApplyOffline(ScmObservation observation)
    {
        Configuration = Acquisition = OwnershipStatus = Cloud = LastReceipt = PendingRecords = PendingPayload = RemainingCapacity = Unmeasured;
        HasCaptureStatus = false;
        CaptureStatus = CaptureEvidence = CaptureSession = CaptureAttention = Unmeasured;
        Sample = lastValidSample is { } time ? $"Last available sample at {DisplayTime(time)}" : "No verified service sample";
        SampleDetails = "No current authenticated service sample.";
        ServiceStatus = observation.Missing ? "Windows service not installed" : observation.State switch
        {
            ServiceControllerStatus.Stopped => "Windows service stopped",
            ServiceControllerStatus.StartPending => "Windows service starting",
            ServiceControllerStatus.StopPending => "Windows service stopping",
            ServiceControllerStatus.Running => "Windows service running",
            ServiceControllerStatus.Paused => "Windows service paused",
            null => "Windows service status unavailable",
            _ => "Windows service state changing"
        };
        StatusDetail = observation.State == ServiceControllerStatus.Running
            ? "Windows reports the service is running. Verify read access or refresh to check local status again."
            : "Capture and delivery measurements will appear when the service responds.";
    }

    [RelayCommand]
    private void OpenProvisioning() =>
        new ProvisioningWindow(authorizedOperator, knownEffectiveBinding)
        {
            Owner = Application.Current.MainWindow
        }.ShowDialog();

    [RelayCommand]
    private void StartService() => Request(ServiceAction.Start);

    [RelayCommand]
    private void StopService() => Request(ServiceAction.Stop);

    [RelayCommand]
    private void RestartService() => Request(ServiceAction.Restart);

    private void Request(ServiceAction action)
    {
        if (!authorizedOperator || observedState is not { } state || !MaintenanceRunner.CanExecute(action, state))
            return;

        if (action != ServiceAction.Start)
        {
            string count = latestSnapshot is { HasPendingRecords: true } snapshot
                ? $"The last service sample showed {snapshot.PendingRecords:N0} records pending receipt."
                : "The number of records pending receipt is unavailable.";
            var confirmation = new MaintenanceConfirmationWindow(Application.Current.MainWindow, action, count);
            if (confirmation.ShowDialog() != true || observedState != state)
                return;
        }

        MaintenanceRecord? operation = null;
        try
        {
            operation = MaintenanceHistory.Request(action, state.ToString(),
                action == ServiceAction.Stop ? "OPERATOR_MAINTENANCE" : "WORKSTATION_RECOVERY");
            MaintenanceRunner.Launch(operation);
            ReadMaintenance();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidOperationException or Win32Exception)
        {
            if (operation is not null)
            {
                try
                {
                    MaintenanceHistory.Record(operation with
                    {
                        State = MaintenanceState.Failed, UpdatedAt = DateTimeOffset.UtcNow,
                        Evidence = "WINDOWS_WORKER_LAUNCH_FAILED"
                    });
                }
                catch (Exception writeError) when (writeError is IOException or UnauthorizedAccessException)
                {
                }
            }
            MaintenanceStatus = "Windows maintenance could not be started.";
        }
    }

    private void ReadMaintenance()
    {
        var operation = MaintenanceHistory.Latest();
        var pending = false;
        if (operation is not null)
        {
            pending = (operation.State is MaintenanceState.Requested or MaintenanceState.Running) &&
                DateTimeOffset.UtcNow - operation.UpdatedAt < TimeSpan.FromSeconds(80);
            var evidence = operation.Evidence switch
            {
                "WINDOWS_CONFIRMED_STOPPED" => "Windows confirmed that the service stopped.",
                "WINDOWS_RUNNING_AND_STATUS_VERIFIED" => $"Windows confirmed that service {operation.ServiceVersion} is running and local status responded.",
                "WINDOWS_ACCESS_DENIED" => "Windows denied this service operation.",
                "RESTART_START_DENIED_AFTER_STOP" => "Windows confirmed the stop and denied the start. The service needs attention.",
                "DEPENDENT_SERVICES_ACTIVE" => "Windows refused to stop Device Connect while a dependent service is active.",
                "WINDOWS_SERVICE_STATE_CHANGED" => "The Windows service changed state before the request could run. Refresh and review its current state.",
                "MAINTENANCE_COORDINATION_UNAVAILABLE" => "The local maintenance control is unavailable or already in use.",
                "REQUEST_INVALID_OR_EXPIRED" => "The request is invalid or expired. Refresh current Windows status to continue.",
                "WINDOWS_WORKER_LAUNCH_FAILED" => "The Windows maintenance process did not start.",
                _ when pending => operation.Evidence == "WINDOWS_CONFIRMED_STOPPED_START_PENDING"
                    ? "Windows confirmed the service stopped. Waiting for restart."
                    : "Waiting for Windows to confirm the service operation.",
                _ => "Completion could not be verified. Review current Windows and local service status before retrying."
            };
            MaintenanceStatus = $"{operation.Action} · {DisplayTime(operation.UpdatedAt)}\n{evidence}";
        }

        CanStart = authorizedOperator && !pending && observedState is { } startState &&
            MaintenanceRunner.CanExecute(ServiceAction.Start, startState);
        CanStopOrRestart = authorizedOperator && !pending && observedState is { } stopState &&
            MaintenanceRunner.CanExecute(ServiceAction.Stop, stopState);
    }

    [RelayCommand]
    private async Task ExportDiagnostics()
    {
        var save = new SaveFileDialog
        {
            FileName = $"device-connect-diagnostics-{DateTimeOffset.Now:yyyyMMdd-HHmmss}.json",
            DefaultExt = ".json",
            Filter = "JSON file (*.json)|*.json",
            OverwritePrompt = true
        };
        if (save.ShowDialog(Application.Current.MainWindow) != true)
            return;

        var snapshot = latestSnapshot;
        var diagnostics = new
        {
            schemaVersion = 1,
            exportedAtUtc = DateTimeOffset.UtcNow,
            source = "Device Connect local workstation",
            windows = new { state = observedState?.ToString(), observedAtUtc = lastScmCheck },
            ipc = snapshot is null ? null : new
            {
                authenticatedAtUtc = lastValidSample, measuredRoundTripMs = localRpcMs,
                serviceVersion = snapshot.ServiceVersion
            },
            local = snapshot is null ? null : new
            {
                snapshot.ConfigurationState, snapshot.AcquisitionState, snapshot.CloudState, snapshot.IssueCode, snapshot.OwnershipState,
                snapshot.CaptureState, snapshot.CaptureEvidenceState, snapshot.CaptureIssueCode,
                snapshot.CaptureCommandVersion, snapshot.CaptureObservedAtUtc,
                unsettledCaptureCommands = snapshot.HasUnsettledCaptureCommands ? (long?)snapshot.UnsettledCaptureCommands : null,
                uncertainCaptureCommands = snapshot.HasUncertainCaptureCommands ? (long?)snapshot.UncertainCaptureCommands : null,
                heldCaptureFrames = snapshot.HasHeldCaptureFrames ? (long?)snapshot.HeldCaptureFrames : null,
                pendingRecords = snapshot.HasPendingRecords ? (long?)snapshot.PendingRecords : null,
                pendingPayloadBytes = snapshot.HasPendingBytes ? (long?)snapshot.PendingBytes : null,
                availableSpoolBytes = snapshot.HasAvailableSpoolBytes ? (long?)snapshot.AvailableSpoolBytes : null,
                lastCloudReceiptAtUtc = ParseTime(snapshot.LastCloudReceiptAtUtc)
            }
        };

        try
        {
            await using var output = new FileStream(save.FileName, FileMode.Create, FileAccess.Write, FileShare.None);
            await JsonSerializer.SerializeAsync(output, diagnostics, new JsonSerializerOptions(JsonSerializerDefaults.Web)
            {
                WriteIndented = true
            });
            await output.FlushAsync();
            MessageBox.Show(Application.Current.MainWindow, "The status snapshot was saved.", "Diagnostics",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(Application.Current.MainWindow, "The diagnostics file could not be saved.", "Diagnostics",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private static bool IsWindowsOperator()
    {
        using var current = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(current);
        if (principal.IsInRole(WindowsBuiltInRole.Administrator))
            return true;

        try
        {
            var operators = (SecurityIdentifier)new NTAccount(Environment.MachineName, LocalMaintenanceContract.OperatorsGroup)
                .Translate(typeof(SecurityIdentifier));
            return principal.IsInRole(operators);
        }
        catch (IdentityNotMappedException)
        {
            return false;
        }
    }

    private static DateTimeOffset? ParseTime(string value) =>
        DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var time) ? time : null;

    private static string DisplayTime(DateTimeOffset time) => time.ToLocalTime().ToString("g");

    private static string DisplayBytes(long bytes) => bytes switch
    {
        < 1024L => $"{bytes:N0} B",
        < 1_048_576L => $"{bytes / 1024d:N1} KiB",
        _ => $"{bytes / 1_048_576d:N1} MiB"
    };

    public void Dispose()
    {
        RefreshCommand.Cancel();
        channel.Dispose();
    }

    private sealed record ScmObservation(ServiceControllerStatus? State, bool Missing, DateTimeOffset SampledAt);
    private sealed record IpcObservation(StatusSnapshot Snapshot, double ElapsedMs);
}
