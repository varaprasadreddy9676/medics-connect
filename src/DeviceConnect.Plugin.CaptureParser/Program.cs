using DeviceConnect.Plugin.CaptureParser;
using DeviceConnect.Plugin.CaptureSdk;

try
{
    var socket = Required("DC_CAPTURE_PARSER_SOCKET");
    var version = Required("DC_CAPTURE_PARSER_VERSION");
    if (version != typeof(CaptureParserService).Assembly.GetName().Version?.ToString(3))
        throw new InvalidOperationException("CAPTURE_PARSER_ASSEMBLY_VERSION_MISMATCH");

    var nonce = new byte[32];
    using (var input = File.OpenRead(Required("DC_CAPTURE_PARSER_NONCE_FILE")))
    {
        input.ReadExactly(nonce);
        if (input.ReadByte() != -1)
            throw new InvalidOperationException("CAPTURE_PARSER_NONCE_INVALID");
    }

    var identity = new CaptureParserIdentity(version, Required("DC_CAPTURE_PARSER_MANIFEST_SHA256"), nonce);
    await using var app = CaptureParserHost.Create(socket, identity);
    await CaptureParserHost.StartAsync(app, socket);
    await app.WaitForShutdownAsync();
    return 0;
}
catch (Exception error) when (error is IOException or ArgumentException or UnauthorizedAccessException or
    InvalidOperationException or PlatformNotSupportedException)
{
    Console.Error.WriteLine("CAPTURE_PARSER_STARTUP_FAILED");
    return 1;
}

static string Required(string key) => Environment.GetEnvironmentVariable(key) is { Length: > 0 } value
    ? value : throw new InvalidOperationException("CAPTURE_PARSER_CONFIGURATION_MISSING");
