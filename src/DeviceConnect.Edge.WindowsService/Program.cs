using System.Runtime.Versioning;
using System.Security.Principal;
using DeviceConnect.Edge.LocalStatus;
using DeviceConnect.Edge.WindowsService;
using DeviceConnect.Edge.WindowsService.Enrollment;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging.EventLog;

[assembly: SupportedOSPlatform("windows")]

if (!OperatingSystem.IsWindows())
{
    Console.Error.WriteLine("The Device Connect edge service requires Windows.");
    return 1;
}

// The per-machine MSI invokes this single fixed action after service registration.
if (args is ["--prepare-data"])
    return InstallerStorage.Prepare();
if (args is ["--install-enrollment-trust", var bundleDirectory])
    return WindowsEnrollmentTrustInstaller.Install(bundleDirectory);
if (args is ["--enrollment-status"])
    return await WindowsEnrollmentPipe.RunClientAsync(redeem: false);
if (args is ["--hold-capture-for-maintenance", var heldAssignment])
    return WindowsCaptureMaintenance.Set(heldAssignment, hold: true);
if (args is ["--release-capture-maintenance", var resumedAssignment])
    return WindowsCaptureMaintenance.Set(resumedAssignment, hold: false);
if (args is ["--maintenance-journal-checkpoint", var checkpointAssignment])
    return await WindowsMaintenanceReadiness.PrintAsync(checkpointAssignment, checkpoint: true);
if (args is ["--maintenance-readiness", var expectedAssignment])
    return await WindowsMaintenanceReadiness.PrintAsync(expectedAssignment);
if (args is ["--redeem-enrollment"])
    return await WindowsEnrollmentPipe.RunClientAsync(redeem: true);
if (args.Length != 0)
    return 2;

if (!OperatingIdentity.TryGetServiceSid(out var serviceSid))
{
    Console.Error.WriteLine("Use Windows Service Control Manager to start DeviceConnectEdge.");
    return 1;
}

var readers = (SecurityIdentifier)new NTAccount(Environment.MachineName, StatusPipeClient.ReadersGroup)
    .Translate(typeof(SecurityIdentifier));
SecurityIdentifier? operators;
try
{
    operators = (SecurityIdentifier)new NTAccount(Environment.MachineName, LocalMaintenanceContract.OperatorsGroup)
        .Translate(typeof(SecurityIdentifier));
}
catch (IdentityNotMappedException)
{
    operators = null; // Existing installations retain status access until Windows maintenance is provisioned.
}
var pipe = new WindowsStatusPipe(serviceSid, readers, operators);
var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions { ContentRootPath = AppContext.BaseDirectory });
builder.Host.UseWindowsService(options => options.ServiceName = StatusPipeClient.ServiceName);
builder.WebHost.UseKestrelCore().UseNamedPipes(options =>
{
    options.CurrentUserOnly = false;
    options.CreateNamedPipeServerStream = pipe.Create;
    options.MaxReadBufferSize = 16_384;
    options.MaxWriteBufferSize = 16_384;
    options.ListenerQueueCount = 2;
});
builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
    options.Limits.MaxConcurrentConnections = 16;
    options.Limits.MaxRequestBodySize = 4096;
    options.Limits.Http2.MaxStreamsPerConnection = 4;
    options.ListenNamedPipe(StatusPipeClient.PipeName, endpoint => endpoint.Protocols = HttpProtocols.Http2);
});
builder.Logging.ClearProviders();
builder.Logging.AddEventLog(settings => settings.SourceName = StatusPipeClient.ServiceName);
builder.Logging.AddFilter<EventLogLoggerProvider>("Microsoft", LogLevel.None);
builder.Services.AddRouting();
builder.Services.AddGrpc(options =>
{
    options.MaxReceiveMessageSize = 1024;
    options.MaxSendMessageSize = 4096;
});
builder.Services.AddSingleton<WindowsEnrollmentService>();
builder.Services.AddHostedService(services =>
    new WindowsEnrollmentPipe(serviceSid, services.GetRequiredService<WindowsEnrollmentService>(),
        services.GetRequiredService<ILogger<WindowsEnrollmentPipe>>()));
builder.Services.AddSingleton<WindowsEdgeWorker>();
builder.Services.AddHostedService(services => services.GetRequiredService<WindowsEdgeWorker>());

var app = builder.Build();
app.MapGrpcService<ServiceStatusEndpoint>();
await app.RunAsync();
return 0;
