using DeviceConnect.Plugin.CaptureSdk;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace DeviceConnect.Plugin.CaptureParser;

public static class CaptureParserHost
{
    public static WebApplication Create(string socketPath, CaptureParserIdentity identity)
    {
        if (OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The independent reference capture parser requires a Unix socket.");
        if (!Path.IsPathFullyQualified(socketPath))
            throw new ArgumentException("An absolute Unix socket path is required.", nameof(socketPath));

        var directory = new DirectoryInfo(Path.GetDirectoryName(socketPath)!);
        const UnixFileMode unsafeBits = UnixFileMode.GroupWrite | UnixFileMode.OtherRead |
            UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if (!directory.Exists || directory.LinkTarget is not null ||
            (File.GetUnixFileMode(directory.FullName) & unsafeBits) != 0 || Path.Exists(socketPath))
            throw new InvalidOperationException("CAPTURE_PARSER_SOCKET_UNSAFE");

        var builder = WebApplication.CreateSlimBuilder();
        builder.Configuration.Sources.Clear();
        builder.Logging.ClearProviders();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            [WebHostDefaults.PreferHostingUrlsKey] = "false"
        });
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.ListenUnixSocket(socketPath, endpoint => endpoint.Protocols = HttpProtocols.Http2);
        });
        builder.Services.AddSingleton(identity);
        builder.Services.AddSingleton<CaptureParserService>();
        builder.Services.AddGrpc(options =>
        {
            options.EnableDetailedErrors = false;
            options.MaxSendMessageSize = CaptureProtocol.MaxWireBytes;
            options.MaxReceiveMessageSize = CaptureProtocol.MaxWireBytes;
        });

        var app = builder.Build();
        app.MapGrpcService<CaptureParserService>();
        return app;
    }

    public static async Task StartAsync(WebApplication app, string path, CancellationToken cancellationToken = default)
    {
        if (OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The independent reference capture parser requires a Unix socket.");
        await app.StartAsync(cancellationToken);
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite |
            UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
    }
}
