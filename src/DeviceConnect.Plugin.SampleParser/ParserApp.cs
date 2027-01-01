using DeviceConnect.Plugin.Sdk;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace DeviceConnect.Plugin.SampleParser;

public static class ParserApp
{
    public static WebApplication Create(string socketPath, ParserIdentity identity)
    {
        if (OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The parser host requires a Unix socket.");
        ArgumentException.ThrowIfNullOrWhiteSpace(socketPath);
        if (!Path.IsPathFullyQualified(socketPath))
            throw new ArgumentException("The parser socket path must be absolute.", nameof(socketPath));
        var directory = new DirectoryInfo(Path.GetDirectoryName(socketPath)!);
        const UnixFileMode unsafeDirectory = UnixFileMode.GroupWrite | UnixFileMode.OtherRead |
            UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if (!directory.Exists || directory.LinkTarget is not null ||
            (File.GetUnixFileMode(directory.FullName) & unsafeDirectory) != 0 || Path.Exists(socketPath))
            throw new InvalidOperationException("PARSER_SOCKET_PATH_UNSAFE");

        var builder = WebApplication.CreateSlimBuilder();
        builder.Configuration.Sources.Clear();
        builder.Logging.ClearProviders();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            [WebHostDefaults.PreferHostingUrlsKey] = "false"
        });
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;
            options.ListenUnixSocket(socketPath, listen => listen.Protocols = HttpProtocols.Http2);
        });
        builder.Services.AddSingleton(identity);
        builder.Services.AddSingleton<ReferenceParser>();
        builder.Services.AddGrpc(options =>
        {
            options.EnableDetailedErrors = false;
            options.MaxReceiveMessageSize = ParserWire.MaxRpcBytes;
            options.MaxSendMessageSize = ParserWire.MaxReplyBytes;
        });
        var app = builder.Build();
        app.MapGrpcService<ReferenceParser>();
        return app;
    }

    public static async Task StartAsync(WebApplication app, string socketPath,
        CancellationToken cancellationToken = default)
    {
        if (OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The parser host requires a Unix socket.");
        await app.StartAsync(cancellationToken);
        File.SetUnixFileMode(socketPath, UnixFileMode.UserRead | UnixFileMode.UserWrite |
            UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
    }
}
