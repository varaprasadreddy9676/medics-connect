using System.Runtime.InteropServices;
using System.Text.Json;
using DeviceConnect.Cloud.CaptureWorker;
using DeviceConnect.Contracts;
using DeviceConnect.Plugin.CaptureSdk;
using Npgsql;

const string Unavailable = "CAPTURE_PARSE_WORKER_UNAVAILABLE";
try
{
    var scope = new CaptureWorkerScope(ReadId("DC_CAPTURE_WORKER_TENANT_ID"), ReadId("DC_CAPTURE_WORKER_FACILITY_ID"));
    var actor = ReadId("DC_CAPTURE_WORKER_ACTOR_ID");
    await using var source = NpgsqlDataSource.Create(Required("DC_CAPTURE_WORKER_POSTGRES"));
    var config = new FileInfo(Required("DC_CAPTURE_WORKER_PARSERS_FILE"));
    if (config.Length is < 2 or > 64 * 1024)
        throw new InvalidOperationException("CAPTURE_WORKER_DEPLOYMENTS_INVALID");
    var deployments = JsonSerializer.Deserialize<CaptureDeploymentModel[]>(await File.ReadAllBytesAsync(config.FullName),
        WireJson.Options) ?? throw new InvalidOperationException("CAPTURE_WORKER_DEPLOYMENTS_INVALID");
    if (deployments.Length is < 1 or > 64 || deployments.Any(d => d is null || d.PluginId != CaptureProtocol.PluginId))
        throw new InvalidOperationException("CAPTURE_WORKER_DEPLOYMENTS_INVALID");

    using var processor = new CaptureProcessor(deployments.Select(deployment =>
    {
        var nonce = new byte[32];
        using var input = File.OpenRead(deployment.NonceFile);
        input.ReadExactly(nonce);
        if (input.ReadByte() != -1)
            throw new InvalidOperationException("CAPTURE_WORKER_NONCE_INVALID");

        return new CaptureDeployment(deployment.PackageSha256, deployment.SocketPath,
            new CaptureParserIdentity(deployment.PackageVersion, deployment.ManifestSha256, nonce));
    }));
    var store = new CaptureParseStore(source, actor);
    using var stopping = new CancellationTokenSource();
    using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, signal =>
    {
        signal.Cancel = true;
        stopping.Cancel();
    });
    using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, signal =>
    {
        signal.Cancel = true;
        stopping.Cancel();
    });
    var ct = stopping.Token;

    try
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var lease = await store.ClaimAsync(scope, ct);
                if (lease is null)
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(500), ct);
                    continue;
                }

                var candidate = await processor.ParseAsync(lease, ct);
                await store.CompleteAsync(lease, candidate, ct);
            }
            catch (NpgsqlException error) when (error.IsTransient)
            {
                Console.Error.WriteLine("CAPTURE_PARSE_STORAGE_TEMPORARILY_UNAVAILABLE");
                await Task.Delay(TimeSpan.FromSeconds(2), ct);
            }
        }
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        // The outstanding immutable lease snapshot remains recoverable after restart.
    }

    return 0;
}
catch (Exception error) when (error is NpgsqlException or ArgumentException or InvalidOperationException or
    IOException or UnauthorizedAccessException or JsonException or PlatformNotSupportedException)
{
    Console.Error.WriteLine(Unavailable);
    return 1;
}

static string Required(string name) => Environment.GetEnvironmentVariable(name) is { Length: > 0 } value
    ? value : throw new InvalidOperationException("CAPTURE_WORKER_CONFIGURATION_MISSING");
static Guid ReadId(string name) => Required(name) is var text && WireJson.IsId(text)
    ? Guid.Parse(text) : throw new InvalidOperationException("CAPTURE_WORKER_IDENTITY_INVALID");

internal sealed record CaptureDeploymentModel(string PluginId, string PackageVersion, string ManifestSha256,
    string PackageSha256, string SocketPath, string NonceFile);
