using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using DeviceConnect.Cloud.Dispatcher;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;
using Npgsql;

if (args.Length != 2 || args[0] != "--synthetic")
{
    Console.Error.WriteLine("Usage: DeviceConnect.Cloud.Dispatcher --synthetic <route-grants.json>");
    return 2;
}

using var shutdown = new CancellationTokenSource();
using var cancelInterrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, signal =>
{
    signal.Cancel = true;
    shutdown.Cancel();
});
using var cancelTerminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, signal =>
{
    signal.Cancel = true;
    shutdown.Cancel();
});
var routes = new List<RouteRuntime>();
try
{
    var database = Environment.GetEnvironmentVariable("DC_DISPATCH_DATABASE");
    if (string.IsNullOrWhiteSpace(database))
    {
        throw new InvalidDataException("Dispatcher database is missing.");
    }

    var configPath = Path.GetFullPath(args[1]);
    var configDirectory = Path.GetDirectoryName(configPath)!;
    await using var input = File.OpenRead(configPath);
    var configBytes = await PinnedHttps.ReadBoundedAsync(input, input.Length, 32768, shutdown.Token);
    var grants = JsonSerializer.Deserialize<RouteGrant[]>(configBytes, WireJson.Options);
    if (grants is null || grants.Length is < 1 or > 32)
    {
        throw new InvalidDataException("Dispatcher route grants cross bounds.");
    }

    var knownScopes = new HashSet<RouteScope>();
    var knownKeys = new HashSet<string>(StringComparer.Ordinal);
    foreach (var grant in grants)
    {
        if (grant is null || grant.TenantId == Guid.Empty || grant.FacilityId == Guid.Empty ||
            grant.DestinationId == Guid.Empty || grant.CaptureDirectRouteId == Guid.Empty || !WebhookSignature.IsKeyId(grant.KeyId) ||
            grant.Origin is null || !IPAddress.TryParse(grant.ApprovedIp, out var address) ||
            !knownScopes.Add(new RouteScope(grant.TenantId, grant.FacilityId, grant.DestinationId)))
        {
            throw new InvalidDataException("Dispatcher route grant is invalid.");
        }

        var key = ProtectedSecret.Read(Path.GetFullPath(grant.KeyPath, configDirectory), 128);
        try
        {
            if (key.Length < 32 || !knownKeys.Add(WireJson.Sha256(key)))
            {
                throw new InvalidDataException("Each independent synthetic route requires its own signing key.");
            }

            var http = PinnedHttps.Create(grant.Origin, address, Path.GetFullPath(grant.RootPath, configDirectory));
            routes.Add(new RouteRuntime(new RouteScope(grant.TenantId, grant.FacilityId, grant.DestinationId),
                new WebhookSender(http, grant.Origin, grant.KeyId, key, TimeProvider.System), http, key, grant.CaptureDirectRouteId));
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    await using var pool = NpgsqlDataSource.Create(database);
    var store = new DispatcherStore(pool);
    Console.WriteLine($"Synthetic delivery dispatcher running with {routes.Count} approved route grant(s).");
    await Task.WhenAll(routes.Select(route => RunRouteAsync(route, store, shutdown.Token)));
    return 0;
}
catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
{
    return 0;
}
catch (Exception exception) when (exception is IOException or CryptographicException or JsonException or
    UnauthorizedAccessException or ArgumentException or NpgsqlException)
{
    Console.Error.WriteLine("DISPATCHER_CONFIGURATION_OR_STORAGE_UNAVAILABLE");
    return 1;
}
finally
{
    foreach (var route in routes)
    {
        route.Client.Dispose();
        CryptographicOperations.ZeroMemory(route.Key);
    }
}

static async Task RunRouteAsync(RouteRuntime route, DispatcherStore store, CancellationToken shutdown)
{
    while (true)
    {
        shutdown.ThrowIfCancellationRequested();
        try
        {
            var lease = await store.ClaimAsync(route.Scope, route.CaptureDirectRouteId, shutdown);
            if (lease is null)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(300), shutdown);
                continue;
            }

            var result = await route.Sender.SendAsync(lease, shutdown);
            await store.CompleteAsync(lease, result, shutdown);
        }
        catch (NpgsqlException)
        {
            Console.Error.WriteLine("DISPATCH_ROUTE_STORAGE_UNAVAILABLE");
            await Task.Delay(TimeSpan.FromSeconds(2), shutdown);
        }
    }
}

internal sealed record RouteGrant(Guid TenantId, Guid FacilityId, Guid DestinationId, Uri Origin,
    string ApprovedIp, string KeyId, string KeyPath, string RootPath, Guid? CaptureDirectRouteId = null);
internal sealed record RouteRuntime(RouteScope Scope, WebhookSender Sender, HttpClient Client, byte[] Key, Guid? CaptureDirectRouteId);
