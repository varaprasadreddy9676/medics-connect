using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using Amazon.Runtime;
using DeviceConnect.Artifacts;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

if (args.Length != 0 && args.Length != 4)
{
    Console.Error.WriteLine("Usage: DeviceConnect.ArtifactWorker [reconcile tenantId facilityId rawId]");
    return 2;
}

var configuration = new ConfigurationBuilder().AddEnvironmentVariables().Build();
string Required(string name) => configuration[name] is { Length: > 0 } value ? value :
    throw new InvalidOperationException($"Missing artifact worker setting {name}.");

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

try
{
    var workerId = Guid.Parse(Required("DC_ARTIFACT_WORKER_ID"));
    if (workerId == Guid.Empty)
    {
        throw new InvalidDataException("A stable artifact worker audit identity is required.");
    }

    var sitesPath = Required("DC_ARTIFACT_WORKER_SITES");
    var socketPath = Required("DC_ARTIFACT_CLAMD_SOCKET");
    if (!Path.IsPathFullyQualified(socketPath) || socketPath.Length > 100)
    {
        throw new InvalidDataException("The scanner requires a bounded absolute local Unix socket path.");
    }

    var scanner = new ClamAvArtifactScanner(new UnixDomainSocketEndPoint(socketPath));
    await using var input = File.OpenRead(sitesPath);
    var content = await PinnedHttps.ReadBoundedAsync(input, input.Length, 4096, shutdown.Token);
    var sites = JsonSerializer.Deserialize<ArtifactSite[]>(content, WireJson.Options);
    if (sites is null || sites.Length is < 1 or > 32 ||
        sites.Any(site => site is null || site.TenantId == Guid.Empty || site.FacilityId == Guid.Empty) ||
        sites.Distinct().Count() != sites.Length)
    {
        throw new InvalidDataException("The artifact worker requires an explicit, unique list of authorized facilities.");
    }

    await using var database = NpgsqlDataSource.Create(Required("DC_ARTIFACT_WORKER_DATABASE"));
    await ValidateWorkerAsync(database, sites, shutdown.Token);
    await using var services = new ServiceCollection().AddReferenceObjectStore(configuration).BuildServiceProvider();
    var objects = services.GetRequiredService<IArtifactObjectStore>();
    var worker = new ArtifactWorker(new ArtifactMaintenanceStore(database), objects, scanner, workerId);

    if (args.Length != 0)
    {
        if (args[0] != "reconcile" || !WireJson.IsId(args[1]) || !WireJson.IsId(args[2]) || !WireJson.IsId(args[3]))
        {
            return 2;
        }

        var site = new ArtifactSite(Guid.Parse(args[1]), Guid.Parse(args[2]));
        if (!sites.Contains(site))
        {
            Console.Error.WriteLine("ARTIFACT_WORKER_SCOPE_REFUSED");
            return 1;
        }

        var result = await worker.ReconcileAsync(site, Guid.Parse(args[3]), shutdown.Token);
        Console.WriteLine(result.Code);
        return result.Valid ? 0 : 1;
    }

    using var scans = new SemaphoreSlim(4, 4);
    using var cleanup = new SemaphoreSlim(2, 2);
    Console.WriteLine($"Reference artifact worker active for {sites.Length} authorized facility scope(s).");
    await Task.WhenAll(sites.SelectMany(site => new[]
    {
        WorkLoopAsync(site, scans, worker.ScanOneAsync, shutdown.Token),
        WorkLoopAsync(site, cleanup, worker.CleanupOneAsync, shutdown.Token),
    }));
    return 0;
}
catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
{
    return 0;
}
catch (Exception exception) when (exception is InvalidOperationException or JsonException or ArgumentException or
    FormatException or IOException or UnauthorizedAccessException or NpgsqlException or AmazonServiceException)
{
    Console.Error.WriteLine("ARTIFACT_WORKER_CONFIGURATION_OR_SCOPE_REFUSED");
    return 1;
}

static async Task ValidateWorkerAsync(NpgsqlDataSource database, IReadOnlyList<ArtifactSite> sites, CancellationToken cancellationToken)
{
    await using var connection = await database.OpenConnectionAsync(cancellationToken);
    await using var role = new NpgsqlCommand("""
        SELECT pg_has_role(current_user,'dc_artifact_worker','MEMBER') AND NOT rol.rolsuper AND NOT rol.rolbypassrls
            AND NOT pg_has_role(current_user,'dc_ingress','MEMBER') AND NOT pg_has_role(current_user,'dc_control','MEMBER')
        FROM pg_roles rol WHERE rol.rolname=current_user
        """, connection);
    if (await role.ExecuteScalarAsync(cancellationToken) is not true)
    {
        throw new InvalidDataException("The artifact worker must use its separate least-privilege database login.");
    }

    await using var allowed = new NpgsqlCommand("SELECT dc.worker_has_scope(@tenant,@facility)", connection);
    var tenant = allowed.Parameters.Add("tenant", NpgsqlTypes.NpgsqlDbType.Uuid);
    var facility = allowed.Parameters.Add("facility", NpgsqlTypes.NpgsqlDbType.Uuid);
    foreach (var site in sites)
    {
        tenant.Value = site.TenantId;
        facility.Value = site.FacilityId;
        if (await allowed.ExecuteScalarAsync(cancellationToken) is not true)
        {
            throw new InvalidDataException("The artifact worker database identity is missing a configured facility grant.");
        }
    }
}

static async Task WorkLoopAsync(
    ArtifactSite site, SemaphoreSlim budget, Func<ArtifactSite, CancellationToken, Task<bool>> step, CancellationToken shutdown)
{
    while (true)
    {
        shutdown.ThrowIfCancellationRequested();
        var worked = false;
        await budget.WaitAsync(shutdown);
        try
        {
            worked = await step(site, shutdown);
        }
        catch (Exception error) when (error is NpgsqlException or AmazonServiceException or HttpRequestException or IOException ||
            (error is OperationCanceledException && !shutdown.IsCancellationRequested))
        {
            Console.Error.WriteLine("ARTIFACT_WORK_DEFERRED");
        }
        finally
        {
            budget.Release();
        }

        if (!worked)
        {
            await Task.Delay(TimeSpan.FromSeconds(3), shutdown);
        }
    }
}
