using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using DeviceConnect.Edge.LocalStatus;
using Grpc.Core;
using StatusService = DeviceConnect.Edge.LocalStatus.LocalStatus;

namespace DeviceConnect.Desktop;

internal static class MaintenanceRunner
{
    private static readonly TimeSpan TransitionTimeout = TimeSpan.FromSeconds(25);

    internal static void Launch(MaintenanceRecord operation)
    {
        var executable = Environment.ProcessPath ?? throw new InvalidOperationException("Desktop binary identity unavailable.");
        if (!Path.GetFileName(executable).Equals("DeviceConnect.Desktop.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("A Windows Desktop executable is required for maintenance.");
        var start = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true };
        start.ArgumentList.Add("--local-maintenance");
        start.ArgumentList.Add(operation.OperationId.ToString("N"));
        using var child = Process.Start(start) ?? throw new InvalidOperationException("Windows could not start maintenance.");
    }

    internal static async Task<int> RunAsync(Guid operationId)
    {
        try
        {
            if (MaintenanceHistory.Read(operationId) is not { State: MaintenanceState.Requested })
                return 2;

            await using var claim = MaintenanceHistory.Claim(operationId);
            var request = MaintenanceHistory.Read(operationId);
            if (request is not { State: MaintenanceState.Requested } || request.OperationId != operationId ||
                request.ActorSid != MaintenanceHistory.CurrentActor())
                return 2;

            var now = DateTimeOffset.UtcNow;
            if (request.RequestedAt > now || now - request.RequestedAt > TimeSpan.FromSeconds(60) ||
                !Enum.TryParse<ServiceControllerStatus>(request.ExpectedState, out var expected) ||
                expected.ToString() != request.ExpectedState || !CanExecute(request.Action, expected) ||
                request.Reason is not ("OPERATOR_MAINTENANCE" or "WORKSTATION_RECOVERY"))
                return Finish(request, MaintenanceState.Refused, "REQUEST_INVALID_OR_EXPIRED");
            try
            {
                await using var coordination = await AcquireAsync();
                return await PerformAsync(request);
            }
            catch (UnauthorizedAccessException)
            {
                return Finish(request, MaintenanceState.Refused, "WINDOWS_ACCESS_DENIED");
            }
            catch (IOException)
            {
                return Finish(request, MaintenanceState.Refused, "MAINTENANCE_COORDINATION_UNAVAILABLE");
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return 1;
        }
    }

    private static async Task<int> PerformAsync(MaintenanceRecord request)
    {
        using var service = new ServiceController(StatusPipeClient.ServiceName, ".");
        ServiceControllerStatus? lastVerifiedState = null;
        try
        {
            var original = service.Status;
            if (!request.ExpectedState.Equals(original.ToString(), StringComparison.Ordinal) ||
                !CanExecute(request.Action, original))
                return Finish(request, MaintenanceState.Refused, "WINDOWS_SERVICE_STATE_CHANGED", original);

            MaintenanceHistory.Record(request with
            {
                UpdatedAt = DateTimeOffset.UtcNow,
                State = MaintenanceState.Running,
                Evidence = "AWAITING_WINDOWS_TRANSITION",
                ScmState = original.ToString()
            });

            if (request.Action is ServiceAction.Stop or ServiceAction.Restart)
            {
                service.Stop(stopDependentServices: false);
                if (!await ObserveAsync(service, ServiceControllerStatus.Stopped))
                    return Finish(request, MaintenanceState.Uncertain, "STOP_UNVERIFIED", service.Status);

                lastVerifiedState = ServiceControllerStatus.Stopped;
                if (request.Action == ServiceAction.Stop)
                    return Finish(request, MaintenanceState.Succeeded, "WINDOWS_CONFIRMED_STOPPED", service.Status);

                MaintenanceHistory.Record(request with
                {
                    UpdatedAt = DateTimeOffset.UtcNow,
                    State = MaintenanceState.Running,
                    Evidence = "WINDOWS_CONFIRMED_STOPPED_START_PENDING",
                    ScmState = ServiceControllerStatus.Stopped.ToString()
                });
            }

            service.Start();
            if (!await ObserveAsync(service, ServiceControllerStatus.Running))
                return Finish(request, MaintenanceState.Uncertain, "START_UNVERIFIED", service.Status);

            lastVerifiedState = ServiceControllerStatus.Running;
            var version = await VerifyLocalStatusAsync();
            service.Refresh();
            if (service.Status != ServiceControllerStatus.Running || version is null)
                return Finish(request, MaintenanceState.Uncertain, "LOCAL_READINESS_UNVERIFIED", service.Status);

            return Finish(request, MaintenanceState.Succeeded, "WINDOWS_RUNNING_AND_STATUS_VERIFIED",
                ServiceControllerStatus.Running, version);
        }
        catch (InvalidOperationException exception) when (exception.InnerException is Win32Exception { NativeErrorCode: 5 })
        {
            return Finish(request, MaintenanceState.Refused,
                lastVerifiedState == ServiceControllerStatus.Stopped ? "RESTART_START_DENIED_AFTER_STOP" : "WINDOWS_ACCESS_DENIED",
                lastVerifiedState);
        }
        catch (InvalidOperationException exception) when (exception.InnerException is Win32Exception { NativeErrorCode: 1051 })
        {
            return Finish(request, MaintenanceState.Refused, "DEPENDENT_SERVICES_ACTIVE");
        }
        catch (Exception error) when (error is Win32Exception or InvalidOperationException)
        {
            return Finish(request, MaintenanceState.Uncertain, "WINDOWS_CONTROL_UNVERIFIED", lastVerifiedState);
        }
    }

    internal static bool CanExecute(ServiceAction action, ServiceControllerStatus state) => action switch
    {
        ServiceAction.Start => state == ServiceControllerStatus.Stopped,
        ServiceAction.Stop or ServiceAction.Restart => state is ServiceControllerStatus.Running or ServiceControllerStatus.Paused,
        _ => false
    };

    private static async Task<bool> ObserveAsync(ServiceController service, ServiceControllerStatus expected)
    {
        var start = Stopwatch.GetTimestamp();
        do
        {
            service.Refresh();
            if (service.Status == expected)
                return true;

            await Task.Delay(300);
        } while (Stopwatch.GetElapsedTime(start) < TransitionTimeout);

        return false;
    }

    private static async Task<string?> VerifyLocalStatusAsync()
    {
        using var channel = StatusPipeClient.Connect();
        var client = new StatusService.LocalStatusClient(channel);
        var start = Stopwatch.GetTimestamp();
        do
        {
            try
            {
                var snapshot = await client.GetSnapshotAsync(new SnapshotRequest(),
                    deadline: DateTime.UtcNow.AddSeconds(2)).ResponseAsync;
                if (snapshot.ServiceVersion is { Length: > 0 } version)
                    return version;
            }
            catch (RpcException)
            {
                await Task.Delay(300);
            }
        } while (Stopwatch.GetElapsedTime(start) < TimeSpan.FromSeconds(8));

        return null;
    }

    private static async Task<FileStream> AcquireAsync()
    {
        foreach (var item in new[] { LocalMaintenanceContract.StorageRoot, LocalMaintenanceContract.ControlDirectory,
            LocalMaintenanceContract.CoordinationPath })
        {
            if ((File.GetAttributes(item) & FileAttributes.ReparsePoint) != 0)
                throw new UnauthorizedAccessException("The maintenance station path is invalid.");
        }

        var start = Stopwatch.GetTimestamp();
        while (true)
        {
            try
            {
                return new FileStream(LocalMaintenanceContract.CoordinationPath, FileMode.Open, FileAccess.Read, FileShare.None);
            }
            catch (IOException exception) when ((exception.HResult & 0xffff) == 32 &&
                Stopwatch.GetElapsedTime(start) < TimeSpan.FromSeconds(8))
            {
                await Task.Delay(250);
            }
        }
    }

    private static int Finish(MaintenanceRecord request, MaintenanceState outcome, string evidence,
        ServiceControllerStatus? scm = null, string? version = null)
    {
        MaintenanceHistory.Record(request with
        {
            UpdatedAt = DateTimeOffset.UtcNow, State = outcome, Evidence = evidence,
            ScmState = scm?.ToString(), ServiceVersion = version
        });
        return outcome == MaintenanceState.Succeeded ? 0 : 1;
    }
}
