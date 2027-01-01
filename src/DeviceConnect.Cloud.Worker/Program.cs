using System.Runtime.InteropServices;
using System.Text.Json;
using DeviceConnect.Cloud.Worker;
using DeviceConnect.Contracts;
using DeviceConnect.Plugin.Sdk;
using Npgsql;

var phase = "WORKER_CONFIGURATION_FAILED";
try
{
    var scope = new WorkerScope(ReadId("DC_WORKER_TENANT_ID"), ReadId("DC_WORKER_FACILITY_ID"));
    var actor = ReadId("DC_WORKER_ACTOR_ID");
    await using var source = NpgsqlDataSource.Create(Required("DC_WORKER_POSTGRES"));
    phase = "WORKER_PARSER_CONFIG_FAILED";
    var parserConfig = new FileInfo(Required("DC_WORKER_PARSERS_FILE"));
    if (parserConfig.Length is < 2 or > 64 * 1024)
        throw new InvalidOperationException("PARSER_DEPLOYMENT_CONFIG_INVALID");
    var entries = JsonSerializer.Deserialize<ParserConfig[]>(await File.ReadAllBytesAsync(parserConfig.FullName), WireJson.Options)
        ?? throw new InvalidOperationException("PARSER_DEPLOYMENT_CONFIG_INVALID");
    if (entries.Length is < 1 or > 64 || entries.Any(entry => entry is null))
        throw new InvalidOperationException("PARSER_DEPLOYMENT_CONFIG_INVALID");

    phase = "WORKER_PARSER_DEPLOYMENT_FAILED";
    using var processor = new ParseProcessor(entries.Select(entry =>
    {
        var nonce = new byte[32];
        using var file = File.OpenRead(entry.NonceFile);
        file.ReadExactly(nonce);
        if (file.ReadByte() != -1)
            throw new InvalidOperationException("PARSER_DEPLOYMENT_NONCE_INVALID");

        return new ParserDeployment(entry.PackageSha256, entry.SocketPath,
            new ParserIdentity(entry.PluginId, entry.PackageVersion, entry.ManifestSha256, nonce));
    }));
    var store = new ParseStore(source, actor);
    phase = "WORKER_SIGNAL_SETUP_FAILED";
    using var shutdown = new CancellationTokenSource();
    Console.CancelKeyPress += (_, eventArgs) =>
    {
        eventArgs.Cancel = true;
        shutdown.Cancel();
    };
    using var termination = PosixSignalRegistration.Create(PosixSignal.SIGTERM, signal =>
    {
        signal.Cancel = true;
        shutdown.Cancel();
    });

    phase = "WORKER_RUN_FAILED";
    var token = shutdown.Token;
    try
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                var lease = await store.ClaimAsync(scope, token);
                if (lease is null)
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(500), token);
                    continue;
                }

                var outcome = await processor.ParseAsync(lease, token);
                await store.CompleteAsync(lease, outcome, token);
            }
            catch (NpgsqlException error) when (error.IsTransient)
            {
                Console.Error.WriteLine("WORKER_STORAGE_TEMPORARILY_UNAVAILABLE");
                await Task.Delay(TimeSpan.FromSeconds(2), token);
            }
        }
    }
    catch (OperationCanceledException) when (token.IsCancellationRequested)
    {
        // An unfinished lease remains fenced and recoverable by the next worker.
    }
    return 0;
}
catch (Exception error) when (error is ArgumentException or InvalidOperationException or IOException or
    UnauthorizedAccessException or JsonException or NpgsqlException or PlatformNotSupportedException)
{
    var category = error switch
    {
        PostgresException database => database.SqlState,
        JsonException => "INVALID_JSON",
        IOException io => io.GetType().Name,
        ArgumentException => "INVALID_SETTING",
        _ => error.GetType().Name
    };
    Console.Error.WriteLine($"{phase}:{category}");
    return 1;
}

static string Required(string name) =>
    Environment.GetEnvironmentVariable(name) is { Length: > 0 } value
        ? value
        : throw new InvalidOperationException("WORKER_CONFIG_MISSING");

static Guid ReadId(string name) =>
    Required(name) is var id && WireJson.IsId(id)
        ? Guid.Parse(id)
        : throw new InvalidOperationException("WORKER_SCOPE_INVALID");

internal sealed record ParserConfig(string PluginId, string PackageVersion, string ManifestSha256,
    string PackageSha256, string SocketPath, string NonceFile);
