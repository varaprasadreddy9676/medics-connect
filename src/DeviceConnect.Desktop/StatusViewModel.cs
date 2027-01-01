using System.ComponentModel;
using System.Globalization;
using System.ServiceProcess;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using DeviceConnect.Edge.LocalStatus;
using Grpc.Core;
using Grpc.Net.Client;
using StatusService = DeviceConnect.Edge.LocalStatus.LocalStatus;

namespace DeviceConnect.Desktop;

internal sealed partial class StatusViewModel : ObservableObject, IDisposable
{
    private const string Unmeasured = "Unavailable";
    private readonly GrpcChannel channel = StatusPipeClient.Connect();
    private DateTimeOffset? lastValidSample;

    [ObservableProperty]
    public partial string ServiceStatus { get; private set; } = "Checking Windows service";
    [ObservableProperty]
    public partial string StatusDetail { get; private set; } = "Reading local status.";
    [ObservableProperty]
    public partial string Sample { get; private set; } = "Waiting for a service sample";
    [ObservableProperty]
    public partial string Configuration { get; private set; } = Unmeasured;
    [ObservableProperty]
    public partial string Acquisition { get; private set; } = Unmeasured;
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

    [RelayCommand]
    private async Task Refresh(CancellationToken cancellationToken)
    {
        var client = new StatusService.LocalStatusClient(channel);
        try
        {
            var snapshot = await client.GetSnapshotAsync(new SnapshotRequest(),
                deadline: DateTime.UtcNow.AddSeconds(2), cancellationToken: cancellationToken).ResponseAsync;
            Apply(snapshot);
        }
        catch (RpcException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (RpcException)
        {
            await ReadScmStatus(cancellationToken);
            Configuration = Acquisition = Cloud = LastReceipt = PendingRecords = PendingPayload =
                RemainingCapacity = Unmeasured;
            Sample = lastValidSample is { } time
                ? $"Last available sample at {DisplayTime(time)}"
                : "No verified service sample";
        }
    }

    private void Apply(StatusSnapshot snapshot)
    {
        lastValidSample = ParseTime(snapshot.SampledAtUtc);
        ServiceStatus = "Local service reachable";
        StatusDetail = snapshot.IssueCode.Length == 0
            ? $"Authenticated local status · Service {snapshot.ServiceVersion}"
            : $"Local issue · {snapshot.IssueCode.Replace('_', ' ')}";
        Sample = lastValidSample is { } created ? $"Sampled at {DisplayTime(created)}" : "Sample time unavailable";
        Configuration = snapshot.ConfigurationState switch
        {
            "BOUND" => "Signed synthetic assignment",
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

    private async Task ReadScmStatus(CancellationToken cancellationToken)
    {
        try
        {
            var state = await Task.Run(() =>
            {
                using var service = new ServiceController(StatusPipeClient.ServiceName);
                return service.Status;
            }, cancellationToken).WaitAsync(TimeSpan.FromSeconds(2), cancellationToken);

            ServiceStatus = state switch
            {
                ServiceControllerStatus.Stopped => "Windows service stopped",
                ServiceControllerStatus.StartPending => "Windows service starting",
                ServiceControllerStatus.StopPending => "Windows service stopping",
                ServiceControllerStatus.Running => "Windows service running",
                ServiceControllerStatus.Paused => "Windows service paused",
                _ => "Windows service state changing"
            };
            StatusDetail = state == ServiceControllerStatus.Running
                ? "Status could not be verified. Check your workstation read access or ask the service owner for help."
                : "Local capture and delivery details will appear when the service can be reached.";
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (InvalidOperationException exception) when (exception.InnerException is Win32Exception { NativeErrorCode: 1060 })
        {
            ServiceStatus = "Windows service not installed";
            StatusDetail = "Contact the workstation administrator to install Device Connect Edge.";
        }
        catch (Exception exception) when (exception is InvalidOperationException or Win32Exception or System.TimeoutException)
        {
            ServiceStatus = "Windows service status unavailable";
            StatusDetail = "Check workstation permissions and refresh to retry.";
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
}
