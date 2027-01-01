using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DeviceConnect.Cloud.Worker;
using DeviceConnect.Contracts;
using DeviceConnect.Infrastructure.Postgres;
using DeviceConnect.Plugin.Sdk;
using Npgsql;

if (OperatingSystem.IsWindows())
    throw new PlatformNotSupportedException("This worker smoke test uses PostgreSQL and gRPC Unix sockets.");

if (args.Length != 2)
    throw new ArgumentException("Supply the built parser and worker executable assembly paths.");

var adminDsn = Environment.GetEnvironmentVariable("DC_TEST_PG_ADMIN") ??
    throw new InvalidOperationException("A disposable PostgreSQL administrator DSN is required.");
var workerDsn = new NpgsqlConnectionStringBuilder(adminDsn) { Username = "dc_test_worker", Pooling = true }.ConnectionString;
var ingressDsn = new NpgsqlConnectionStringBuilder(adminDsn) { Username = "dc_test_ingress" }.ConnectionString;
await using var admin = new NpgsqlConnection(adminDsn);
await admin.OpenAsync();
await Execute("""
    CREATE ROLE dc_ingress NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_worker NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_test_worker LOGIN NOBYPASSRLS;
    CREATE ROLE dc_test_ingress LOGIN NOBYPASSRLS;
    GRANT dc_worker TO dc_test_worker;
    GRANT dc_ingress TO dc_test_ingress
    """);
foreach (var migration in new[] { "001_ingress.sql", "002_parse.sql" })
    await Execute(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, migration)));

var ct = CancellationToken.None;
var scopeA = new WorkerScope(Guid.NewGuid(), Guid.NewGuid());
var scopeB = new WorkerScope(Guid.NewGuid(), Guid.NewGuid());
var main = NewLane(scopeA, 'a', '1');
var independent = NewLane(scopeA, 'b', '1');
var foreign = NewLane(scopeB, 'c', '1');
var unavailable = NewLane(scopeA, 'd', '2');

foreach (var scope in new[] { scopeA, scopeB })
    await Execute("INSERT INTO dc.facility VALUES (@tenant, @facility)", ("tenant", scope.TenantId), ("facility", scope.FacilityId));
foreach (var lane in new[] { main, independent, foreign, unavailable })
    await SeedLane(lane);

var manifestDigest = new string('e', 64);
var packageDigest = new string('f', 64);
await Execute("""
    INSERT INTO dc.worker_scope_grant VALUES ('dc_test_worker', @tenant, @facility);
    INSERT INTO dc.profile_lock (tenant_id, facility_id, profile_lock, plugin_id, package_version,
        manifest_sha256, parser_package_sha256, mapping_version, context_issuer)
    VALUES (@tenant, @facility, @lock, 'dc.parser.sim-line', '1.0.0', @manifest, @package, '1.0.0', 'urn:dc:demo:order')
    """, ("tenant", scopeA.TenantId), ("facility", scopeA.FacilityId), ("lock", main.ProfileLock),
    ("manifest", manifestDigest), ("package", packageDigest));

var directory = Directory.CreateTempSubdirectory("dc-work-");
File.SetUnixFileMode(directory.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
var socket = Path.Combine(directory.FullName, "p.sock");
var nonceFile = Path.Combine(directory.FullName, "nonce");
var nonce = RandomNumberGenerator.GetBytes(32);
await File.WriteAllBytesAsync(nonceFile, nonce);
var parserStart = StartFor(args[0]);
parserStart.Environment["DC_PARSER_SOCKET"] = socket;
parserStart.Environment["DC_PARSER_VERSION"] = "1.0.0";
parserStart.Environment["DC_PARSER_MANIFEST_SHA256"] = manifestDigest;
parserStart.Environment["DC_PARSER_NONCE_FILE"] = nonceFile;
using var parserProcess = Process.Start(parserStart)!;
try
{
    await Wait(() => Task.FromResult(Path.Exists(socket)), parserProcess);

    await using var workerSource = NpgsqlDataSource.Create(workerDsn);
    await using var ingressSource = NpgsqlDataSource.Create(ingressDsn);
    var ingress = new IngressStore(ingressSource);
    var worker = new ParseStore(workerSource, Guid.NewGuid());
    var parserIdentity = new ParserIdentity("dc.parser.sim-line", "1.0.0", manifestDigest, nonce);
    using var processor = new ParseProcessor([new ParserDeployment(packageDigest, socket, parserIdentity)]);

    var first = await Ingest(main, 1, "ORIGINAL");
    var replay = await Ingest(main, 2, "ORIGINAL");
    var isolated = await Ingest(independent, 1, "ISOLATED");
    var foreignRecord = await Ingest(foreign, 1, "FOREIGN");
    var old = await Claim(first);
    var separate = await Claim(isolated);
    await Complete(separate, processor, "AWAITING_REVIEW");
    await RefuseForeignScope(workerSource, foreignRecord);

    await Execute("UPDATE dc.parse_job SET lease_expires_at = clock_timestamp() - interval '1 second' WHERE raw_id = @raw",
        ("raw", first));
    var reclaimed = await Claim(first);
    Check(reclaimed.AttemptId != old.AttemptId && reclaimed.AttemptNumber == 2, "lease expires and is fenced");
    Check(!await worker.CompleteAsync(old, ParseOutcome.Hold("STALE_TEST"), ct), "stale worker cannot finish");
    Check(await AttemptReason(old.AttemptId) == "PARSE_LEASE_EXPIRED", "durable expired attempt");

    await Execute("""
        CREATE FUNCTION dc.fail_candidate_fixture() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'synthetic candidate rollback'; END
        $$;
        CREATE TRIGGER fail_candidate_fixture BEFORE INSERT ON dc.parse_candidate
            FOR EACH ROW EXECUTE FUNCTION dc.fail_candidate_fixture()
        """);
    try
    {
        await worker.CompleteAsync(reclaimed, await processor.ParseAsync(reclaimed, ct), ct);
        throw new InvalidOperationException("Expected injected candidate insert failure.");
    }
    catch (PostgresException error) when (error.SqlState == PostgresErrorCodes.RaiseException)
    {
        Check(await AttemptReason(reclaimed.AttemptId) is null, "failed completion rolled back attempt");
    }
    await Execute("DROP TRIGGER fail_candidate_fixture ON dc.parse_candidate; DROP FUNCTION dc.fail_candidate_fixture()");
    await Complete(reclaimed, processor, "AWAITING_REVIEW");
    Check((string?)await Scalar("""
        SELECT right_value || ':' || left_value FROM dc.parse_candidate WHERE raw_id = @raw
        """, ("raw", first)) == "15.0:16.00", "exact decimal source fidelity");

    await Complete(await Claim(replay), processor, "POTENTIAL_SOURCE_REPLAY");
    var collision = await Ingest(main, 3, "ORIGINAL", right: "15.1");
    await Complete(await Claim(collision), processor, "SOURCE_MESSAGE_COLLISION");
    var sameMeasurements = await Ingest(main, 4, "DISTINCT");
    await Complete(await Claim(sameMeasurements), processor, "AWAITING_REVIEW");
    Check(await JobOutcome(first) == "SOURCE_MESSAGE_COLLISION",
        "collision also holds the earlier source awaiting review");
    var invalid = await Ingest(main, 5, "MALFORMED", right: "garbage");
    await Complete(await Claim(invalid), processor, "INVALID_INPUT");
    var unmatched = await Ingest(main, 6, "UNMATCHED", context: "");
    await Complete(await Claim(unmatched), processor, "UNMATCHED_CONTEXT");
    Check((string?)await Scalar("SELECT context_identifier FROM dc.parse_candidate WHERE raw_id = @raw",
        ("raw", unmatched)) == "", "unmatched candidate retained for review");

    await Execute("""
        UPDATE dc.parse_job SET state = 'PENDING', failed_attempts = 0, due_at = clock_timestamp()
        WHERE raw_id = @raw
        """, ("raw", sameMeasurements));
    await Complete(await Claim(sameMeasurements), processor, "AWAITING_REVIEW");
    Check((long?)await Scalar("SELECT count(DISTINCT output_sha256) FROM dc.parse_candidate WHERE raw_id = @raw",
        ("raw", sameMeasurements)) == 1, "reprocess preserves deterministic output");

    var missing = await Ingest(unavailable, 1, "NO_LOCK");
    await Complete(await Claim(missing), processor, "BLOCKED_VERSION");
    var revoked = await Ingest(main, 7, "REVOKED");
    var revokedLease = await Claim(revoked);
    var eligibleCandidate = await processor.ParseAsync(revokedLease, ct);
    Check(eligibleCandidate.Candidate is not null, "candidate parsed prior to revocation");
    await Execute("UPDATE dc.profile_lock SET revoked_at = clock_timestamp() WHERE profile_lock = @lock", ("lock", main.ProfileLock));
    Check(await worker.CompleteAsync(revokedLease, eligibleCandidate, ct), "revocation retains held evidence");
    Check(await JobOutcome(revoked) == "BLOCKED_VERSION", "revocation checked again on completion");
    await Execute("UPDATE dc.profile_lock SET revoked_at = NULL WHERE profile_lock = @lock", ("lock", main.ProfileLock));

    var failing = await Ingest(main, 8, "OUTAGE");
    using var offline = new ParseProcessor([new ParserDeployment(packageDigest, Path.Combine(directory.FullName, "absent.sock"), parserIdentity)]);
    for (var attempt = 1; attempt <= 5; attempt++)
    {
        await Complete(await Claim(failing), offline, attempt == 5 ? "PARSE_RETRY_EXHAUSTED" : "PARSER_TEMPORARILY_UNAVAILABLE");
        if (attempt < 5)
        {
            Check(await Scalar("SELECT due_at > clock_timestamp() FROM dc.parse_job WHERE raw_id = @raw", ("raw", failing)) is true,
                "transient parser outage gets bounded backoff");
            await Execute("UPDATE dc.parse_job SET due_at = clock_timestamp() WHERE raw_id = @raw", ("raw", failing));
        }
    }
    Check(await Scalar("SELECT EXISTS (SELECT 1 FROM dc.receipt WHERE raw_id = @raw)", ("raw", failing)) is true,
        "worker failures never remove the durable receipt");

    var processJob = await Ingest(main, 9, "WORKER-PROCESS");
    await RunWorkerProcess(processJob);
    Check(await worker.ClaimAsync(scopeA, ct) is null, "processed jobs cannot be claimed");
    Check(await JobOutcome(foreignRecord) is null, "foreign facility job never advanced");
    Console.WriteLine("Device Connect PostgreSQL parse worker smoke passed.");

    async Task<ParseLease> Claim(Guid raw)
    {
        var lease = await worker.ClaimAsync(scopeA, ct);
        Check(lease?.RawId == raw, "claim is expected and lane ordered");
        return lease!;
    }

    async Task Complete(ParseLease lease, ParseProcessor selected, string expected)
    {
        var outcome = await selected.ParseAsync(lease, ct);
        Check(await worker.CompleteAsync(lease, outcome, ct), "lease completion commits");
        Check(await JobOutcome(lease.RawId) == expected, "expected outcome " + expected);
    }

    async Task RefuseForeignScope(NpgsqlDataSource db, Guid foreignId)
    {
        try
        {
            await worker.ClaimAsync(scopeB, ct);
            throw new InvalidOperationException("Expected worker scope refusal.");
        }
        catch (InvalidOperationException error) when (error.Message == "WORKER_SCOPE_NOT_GRANTED")
        {
            // The direct RLS probe also checks transaction GUCs do not grant a different scope.
        }
        await using var connection = await db.OpenConnectionAsync();
        await using var transaction = await connection.BeginTransactionAsync();
        await using var command = new NpgsqlCommand("""
            SELECT set_config('dc.tenant_id', @tenant, true), set_config('dc.facility_id', @facility, true);
            SELECT EXISTS (SELECT FROM dc.raw_record WHERE raw_id = @raw)
            """, connection, transaction);
        command.Parameters.AddWithValue("tenant", scopeB.TenantId.ToString("D"));
        command.Parameters.AddWithValue("facility", scopeB.FacilityId.ToString("D"));
        command.Parameters.AddWithValue("raw", foreignId);
        await using var result = await command.ExecuteReaderAsync();
        await result.NextResultAsync();
        Check(await result.ReadAsync() && !result.GetBoolean(0), "RLS denies other scopes despite spoofed GUC");
    }

    async Task RunWorkerProcess(Guid raw)
    {
        var deployment = Path.Combine(directory.FullName, "deployments.json");
        await File.WriteAllBytesAsync(deployment, JsonSerializer.SerializeToUtf8Bytes(new[]
        {
            new { pluginId = "dc.parser.sim-line", packageVersion = "1.0.0", manifestSha256 = manifestDigest,
                packageSha256 = packageDigest, socketPath = socket, nonceFile }
        }));
        var start = StartFor(args[1]);
        start.Environment["DC_WORKER_TENANT_ID"] = scopeA.TenantId.ToString("D");
        start.Environment["DC_WORKER_FACILITY_ID"] = scopeA.FacilityId.ToString("D");
        start.Environment["DC_WORKER_ACTOR_ID"] = Guid.NewGuid().ToString("D");
        start.Environment["DC_WORKER_POSTGRES"] = workerDsn;
        start.Environment["DC_WORKER_PARSERS_FILE"] = deployment;
        using var process = Process.Start(start)!;
        try
        {
            await Wait(async () => await JobOutcome(raw) == "AWAITING_REVIEW", process);
        }
        finally
        {
            await Stop(process);
        }
    }

    async Task<Guid> Ingest(Lane lane, int sequence, string mid, string right = "15.0", string context = "TEST-ORDER-1001")
    {
        var raw = Guid.NewGuid();
        var bytes = Encoding.ASCII.GetBytes($"DC1|MID={mid}|CTX={context}|R={right}|L=16.00\n");
        var envelope = new RawEnvelope("1.0", raw.ToString("D"), lane.Gateway.ToString("D"), lane.Assignment.ToString("D"),
            "1", sequence.ToString(System.Globalization.CultureInfo.InvariantCulture), lane.Device.ToString("D"),
            lane.ProfileLock, Guid.NewGuid().ToString("D"), WireJson.Utc(DateTimeOffset.UtcNow),
            "dc.sim.line.v1", "text/plain", mid, bytes.Length, WireJson.Sha256(bytes), Convert.ToBase64String(bytes));
        var ingest = await ingress.IngestAsync(lane.Fingerprint, envelope, ct);
        Check(ingest.Status == 201 && ingest.Receipt is not null, "real ingress commits record, job, and receipt");
        return raw;
    }
}
finally
{
    await Stop(parserProcess);
    directory.Delete(recursive: true);
}

async Task SeedLane(Lane lane)
{
    await Execute("""
        INSERT INTO dc.gateway_identity (tenant_id, facility_id, gateway_id, fingerprint)
        VALUES (@tenant, @facility, @gateway, @fingerprint);
        INSERT INTO dc.assignment (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock, active)
        VALUES (@tenant, @facility, @assignment, 1, @gateway, @device, @lock, true)
        """, ("tenant", lane.Scope.TenantId), ("facility", lane.Scope.FacilityId), ("gateway", lane.Gateway),
        ("fingerprint", lane.Fingerprint), ("assignment", lane.Assignment), ("device", lane.Device), ("lock", lane.ProfileLock));
}

async Task<string?> AttemptReason(Guid attempt) => await Scalar(
    "SELECT reason FROM dc.parse_attempt WHERE attempt_id = @attempt", ("attempt", attempt)) as string;

async Task<string?> JobOutcome(Guid raw) => await Scalar(
    "SELECT outcome_code FROM dc.parse_job WHERE raw_id = @raw", ("raw", raw)) as string;

async Task Execute(string sql, params (string Name, object Value)[] parameters)
{
    await using var query = Command(sql, parameters);
    await query.ExecuteNonQueryAsync();
}

async Task<object?> Scalar(string sql, params (string Name, object Value)[] parameters)
{
    await using var query = Command(sql, parameters);
    return await query.ExecuteScalarAsync();
}

NpgsqlCommand Command(string sql, (string Name, object Value)[] parameters)
{
    var query = new NpgsqlCommand(sql, admin);
    foreach (var (name, value) in parameters)
        query.Parameters.AddWithValue(name, value);
    return query;
}

static Lane NewLane(WorkerScope scope, char fingerprint, char profile) =>
    new(scope, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), new string(fingerprint, 64), new string(profile, 64));

static ProcessStartInfo StartFor(string assembly)
{
    var process = new ProcessStartInfo
    {
        FileName = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet",
        UseShellExecute = false,
        RedirectStandardError = true
    };
    process.ArgumentList.Add(assembly);
    return process;
}

static async Task Wait(Func<Task<bool>> ready, Process process)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    while (!await ready())
    {
        if (process.HasExited)
            throw new InvalidOperationException(await process.StandardError.ReadToEndAsync());
        await Task.Delay(50, timeout.Token);
    }
}

static async Task Stop(Process process)
{
    if (!process.HasExited)
        process.Kill(entireProcessTree: true);
    await process.WaitForExitAsync();
}

static void Check(bool value, string description)
{
    if (!value)
        throw new InvalidOperationException("FAIL: " + description);
}

sealed record Lane(WorkerScope Scope, Guid Gateway, Guid Assignment, Guid Device, string Fingerprint, string ProfileLock);
