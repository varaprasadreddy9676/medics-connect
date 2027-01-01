using DeviceConnect.Plugin.SampleParser;
using DeviceConnect.Plugin.Sdk;

try
{
    var socketPath = Required("DC_PARSER_SOCKET");
    var version = Required("DC_PARSER_VERSION");
    if (version != typeof(ReferenceParser).Assembly.GetName().Version?.ToString(3))
        throw new InvalidOperationException("PARSER_DEPLOYMENT_VERSION_MISMATCH");

    var nonce = new byte[32];
    using (var nonceFile = File.OpenRead(Required("DC_PARSER_NONCE_FILE")))
    {
        nonceFile.ReadExactly(nonce);
        if (nonceFile.ReadByte() != -1)
            throw new InvalidOperationException("PARSER_DEPLOYMENT_NONCE_INVALID");
    }
    var identity = new ParserIdentity("dc.parser.sim-line", version,
        Required("DC_PARSER_MANIFEST_SHA256"), nonce);
    await using var application = ParserApp.Create(socketPath, identity);
    await ParserApp.StartAsync(application, socketPath);
    await application.WaitForShutdownAsync();
    return 0;
}
catch (Exception error) when (error is ArgumentException or IOException or InvalidOperationException or UnauthorizedAccessException)
{
    Console.Error.WriteLine("PARSER_STARTUP_FAILED");
    return 1;
}

static string Required(string name) =>
    Environment.GetEnvironmentVariable(name) is { Length: > 0 } value
        ? value
        : throw new InvalidOperationException("PARSER_DEPLOYMENT_INCOMPLETE");
