using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using DeviceConnect.Artifacts;
using DeviceConnect.Contracts;
using DeviceConnect.Infrastructure.Postgres;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

var postgresOnly = args is ["--synthetic", "--postgres-only"];
if (!postgresOnly && (args is not ["--synthetic", "--apply-migrations"] ||
    Environment.GetEnvironmentVariable("DC_ARTIFACT_S3_BUCKET") != "dc-artifact-smoke"))
{
    Console.Error.WriteLine("Use the isolated smoke launcher and disposable bucket, or request isolated PostgreSQL evidence only.");
    return 2;
}

static NpgsqlDataSource PrivateDb(string name, string? database = null)
{
    var configured = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable(name) ??
        throw new InvalidOperationException($"Missing disposable database setting {name}."));
    if (configured.Host?.StartsWith("/tmp/dc-artifact-pg.", StringComparison.Ordinal) != true)
    {
        throw new InvalidOperationException("The smoke database must be the disposable socket-only test cluster.");
    }

    if (database is not null)
    {
        configured.Database = database;
    }

    return NpgsqlDataSource.Create(configured.ConnectionString);
}

using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(8));
var cancellation = deadline.Token;
await using var admin = PrivateDb("DC_ARTIFACT_TEST_ADMIN");
await using var ingress = PrivateDb("DC_ARTIFACT_TEST_INGRESS");
await using var workerPool = PrivateDb("DC_ARTIFACT_TEST_WORKER");
await using var control = PrivateDb("DC_ARTIFACT_TEST_CONTROL");
foreach (var migration in new[] { "001_ingress", "002_parse", "003_review", "004_dispatch", "005_issuance", "006_artifacts" })
{
    var sql = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, migration + ".sql"), cancellation);
    await DisposedCommand(admin, sql, cancellation);
}

var configuration = new ConfigurationBuilder().AddEnvironmentVariables().Build();
await using var dependencies = postgresOnly ? null : new ServiceCollection().AddReferenceObjectStore(configuration).BuildServiceProvider();
IArtifactObjectStore concreteObjects = postgresOnly ? new LocalObjectFixture() :
    dependencies!.GetRequiredService<IArtifactObjectStore>();
if (postgresOnly)
{
    Console.WriteLine("POSTGRESQL ONLY: object operations use an isolated deterministic fixture. S3 and ClamAV runtime remain unverified.");
}
var injectedObjects = new LoseAfterAssembly(concreteObjects);
var store = new ArtifactIngressStore(ingress);
using var artifact = new ArtifactIngress(store, injectedObjects);
using var restarted = new ArtifactIngress(store, concreteObjects);
var legacy = new IngressStore(ingress);

var primary = new SyntheticSite(Guid.NewGuid());
var secondFacility = new SyntheticSite(primary.Tenant);
var foreign = new SyntheticSite(Guid.NewGuid());
await primary.ProvisionAsync(admin, 2L * ArtifactV2.PartBytes + 8192, cancellation);
await secondFacility.ProvisionAsync(admin, 2L * ArtifactV2.PartBytes + 8192, cancellation);
await foreign.ProvisionAsync(admin, 1_048_576, cancellation);

var body = Enumerable.Repeat((byte)'A', ArtifactV2.PartBytes + 49).ToArray();
var expected = primary.Artifact(body, 1);
var first = await artifact.InitializeAsync(primary.Fingerprint, expected, cancellation);
Require(first.Status == 201 && first.Value is not null, "Artifact initialization did not reserve the head.");
var uploadId = Guid.Parse(first.Value!.UploadId);
Require(await legacy.IngestAsync(primary.Fingerprint, primary.V1(1), cancellation) is { Status: 409, Code: "SEQUENCE_CONFLICT" },
    "V1 accepted a competing live artifact head.");
Require((await artifact.StatusAsync(foreign.Fingerprint, uploadId, cancellation)).Status == 404,
    "A foreign gateway enumerated the upload.");
Require((await artifact.InitializeAsync(secondFacility.Fingerprint, secondFacility.Artifact("same tenant\n"u8.ToArray(), 1),
    cancellation)).Status == 429, "Tenant-wide quota was bypassed from a second facility.");
Require((await artifact.ReceiptAsync(primary.Fingerprint, Guid.Parse(expected.RawId), cancellation)).Status == 404,
    "Initialization was confused with a durable receipt.");

var partOne = body[..ArtifactV2.PartBytes];
var partTwo = body[ArtifactV2.PartBytes..];
var part1 = new ArtifactPartV2(1, partOne.Length, WireJson.Sha256(partOne));
var part2 = new ArtifactPartV2(2, partTwo.Length, WireJson.Sha256(partTwo));
ArtifactPartV2[] parts = [part1, part2];
var manifest = new ArtifactCompleteV2("2.0", ArtifactV2.ManifestDigest(parts), parts);
var corrupted = (byte[])partTwo.Clone();
corrupted[^1] ^= 1;
Require((await Stage(artifact, primary, uploadId, part2, corrupted)).Status == 422,
    "A changed part passed its integrity check.");
Require((await Stage(artifact, primary, uploadId, part2, partTwo)).Status == 204,
    "Exact retry did not stage the final part.");
Require((await restarted.StatusAsync(primary.Fingerprint, uploadId, cancellation)).Value?.StoredParts is [var only] &&
    only == part2, "Resumed status did not retain the exact staged part.");
Require((await restarted.CompleteAsync(primary.Fingerprint, uploadId, manifest, cancellation)).Status == 409,
    "A partial manifest yielded a durable receipt.");
Require((await Stage(restarted, primary, uploadId, part1, partOne)).Status == 204, "The missing part couldn't resume.");
Require((await Stage(restarted, primary, uploadId, part1, partOne)).Status == 204, "Exact part replay was not idempotent.");
Require((await Stage(restarted, primary, uploadId, part2 with { PartSha256 = WireJson.Sha256(corrupted) }, corrupted)).Status == 409,
    "Altered part replay overwrote staged evidence.");

// Copy the disposable database before artifact completion. This preserves a real older catalog/data snapshot.
admin.Clear();
ingress.Clear();
workerPool.Clear();
control.Clear();
await using (var snapshotAdmin = PrivateDb("DC_ARTIFACT_TEST_ADMIN", "template1"))
{
    await DisposedCommand(snapshotAdmin, "CREATE DATABASE dc_artifact_smoke_restore TEMPLATE postgres", cancellation);
}

Require((await artifact.CompleteAsync(primary.Fingerprint, uploadId, manifest, cancellation)).Status == 503,
    "Fault-injected versioned object response yielded a receipt.");
Require((await artifact.ReceiptAsync(primary.Fingerprint, Guid.Parse(expected.RawId), cancellation)).Status == 404,
    "An assembled object alone created a durable receipt.");
await DisposedCommand(admin, """
    CREATE FUNCTION dc.fail_artifact_smoke_receipt()
    RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'synthetic receipt failure' USING ERRCODE='58000'; END$$;
    CREATE TRIGGER fail_artifact_smoke_receipt BEFORE INSERT ON dc.artifact_receipt
        FOR EACH ROW EXECUTE FUNCTION dc.fail_artifact_smoke_receipt();
    """, cancellation);
Require((await restarted.CompleteAsync(primary.Fingerprint, uploadId, manifest, cancellation)).Status == 503,
    "Atomic database failure produced an artifact receipt.");
Require(await primary.ScalarAsync<long>(admin, """
    SELECT count(*) FROM dc.raw_evidence_identity WHERE tenant_id=@tenant AND facility_id=@facility
    """, cancellation) == 0, "An identity survived a failed receipt transaction.");
await DisposedCommand(admin, """
    DROP TRIGGER fail_artifact_smoke_receipt ON dc.artifact_receipt;
    DROP FUNCTION dc.fail_artifact_smoke_receipt();
    """, cancellation);

var finalized = await restarted.CompleteAsync(primary.Fingerprint, uploadId, manifest, cancellation);
var receipt = finalized.Value;
Require(finalized.Status == 201 && receipt is not null && receipt.Matches(expected, manifest.ManifestSha256), "Completed object did not receive durable proof.");
var rawId = Guid.Parse(expected.RawId);
Require((await restarted.CompleteAsync(primary.Fingerprint, uploadId, manifest, cancellation)).Value == receipt,
    "Finalization replay did not return the same immutable receipt.");
Require((await restarted.ReceiptAsync(foreign.Fingerprint, rawId, cancellation)).Status == 404,
    "A foreign gateway enumerated the artifact receipt.");
var following = primary.V1(2);
var before = await legacy.IngestAsync(primary.Fingerprint, following, cancellation);
var replay = await legacy.IngestAsync(primary.Fingerprint, following, cancellation);
Require(before.Status == 201 && replay.Status == 200 && before.Receipt == replay.Receipt,
    "V2 completion did not preserve V1 sequencing and exact receipt replay.");
Require(await legacy.IngestAsync(primary.Fingerprint, primary.V1(3) with { RawId = expected.RawId }, cancellation)
    is { Status: 409, Code: "RAW_ID_CONFLICT" }, "V1 accepted a raw ID already used by immutable V2 evidence.");
Console.WriteLine(postgresOnly
    ? "PASS PostgreSQL atomic receipt, multipart metadata replay and corruption refusal, tenant quota and V1 fencing with deterministic object fixture."
    : "PASS private S3 version/assembly, real PostgreSQL atomic receipt, multipart replay and corruption refusal, tenant quota and V1 fencing.");

var actor = Guid.NewGuid();
await primary.ExecuteAsync(admin, """
    INSERT INTO dc.artifact_access_grant (tenant_id,facility_id,actor_id,raw_id,expires_at)
    VALUES (@tenant,@facility,@actor,@raw,clock_timestamp()+interval '10 minutes')
    """, cancellation, ("actor", actor), ("raw", rawId));
var attachments = new ArtifactAttachmentService(control, concreteObjects);
Require(await attachments.OpenAuthorizedActorAsync(primary.Scope, actor, rawId, cancellation)
    is IStatusCodeHttpResult { StatusCode: 404 }, "Unscanned evidence was exposed to an authorized attachment actor.");

var scannerSocket = postgresOnly ? null : Environment.GetEnvironmentVariable("DC_ARTIFACT_TEST_CLAMD_SOCKET");
if (scannerSocket is { Length: > 0 })
{
    var maintenance = new ArtifactMaintenanceStore(workerPool);
    var scanner = new ClamAvArtifactScanner(new UnixDomainSocketEndPoint(scannerSocket));
    var processor = new ArtifactWorker(maintenance, concreteObjects, scanner, Guid.NewGuid());
    Require(await processor.ScanOneAsync(primary.Scope, cancellation), "No real scanner job available after receipt.");
    Require(await primary.ScalarAsync<string>(admin, "SELECT state FROM dc.artifact_scan_job WHERE tenant_id=@tenant AND facility_id=@facility",
        cancellation) == "CLEAN", "The real local scanner did not attest the benign artifact.");
    var authorized = await attachments.OpenAuthorizedActorAsync(primary.Scope, actor, rawId, cancellation);
    await using var downloaded = new MemoryStream();
    var response = new DefaultHttpContext { RequestAborted = cancellation };
    response.Response.Body = downloaded;
    await authorized.ExecuteAsync(response);
    Require(response.Response.StatusCode == 200 && downloaded.ToArray().AsSpan().SequenceEqual(body),
        "The granted scanned artifact did not download as exact immutable bytes.");
    Require(await attachments.OpenAuthorizedActorAsync(primary.Scope, Guid.NewGuid(), rawId, cancellation)
        is IStatusCodeHttpResult { StatusCode: 404 }, "A different JWT actor was able to read the artifact.");
    var signatureFixture = """X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"""u8.ToArray();
    var testSample = primary.Artifact(signatureFixture, 3);
    var maliciousUpload = (await restarted.InitializeAsync(primary.Fingerprint, testSample, cancellation)).Value ??
        throw new InvalidOperationException("Unable to initialize the local antimalware test fixture.");
    var maliciousUploadId = Guid.Parse(maliciousUpload.UploadId);
    var testPart = new ArtifactPartV2(1, signatureFixture.Length, WireJson.Sha256(signatureFixture));
    Require((await Stage(restarted, primary, maliciousUploadId, testPart, signatureFixture)).Status == 204,
        "The local antimalware fixture could not be staged for containment.");
    var testManifest = new ArtifactCompleteV2("2.0", ArtifactV2.ManifestDigest([testPart]), [testPart]);
    Require((await restarted.CompleteAsync(primary.Fingerprint, maliciousUploadId, testManifest, cancellation)).Status == 201 &&
        await processor.ScanOneAsync(primary.Scope, cancellation),
        "The antimalware fixture did not enter the isolated scan job.");
    Require(await primary.ScalarAsync<string>(admin, """
        SELECT outcome_code FROM dc.artifact_scan_job WHERE tenant_id=@tenant AND facility_id=@facility AND state='HELD'
        """, cancellation) == "SCAN_UNSAFE_CONTENT",
        "The real ClamAV scanner did not hold the standard harmless antimalware test fixture.");

    Console.WriteLine("PASS real ClamAV verdict, explicit scoped attachment, exact bytes and unrelated actor denial.");
}
else
{
    Console.WriteLine("UNVERIFIED real ClamAV clean/malicious verdict and clean download. Provide an isolated local ClamAV socket.");
}

var abortedMetadata = secondFacility.Artifact("discard only this synthetic stage\n"u8.ToArray(), 1);
var abandoned = (await restarted.InitializeAsync(secondFacility.Fingerprint, abortedMetadata, cancellation)).Value ??
    throw new InvalidOperationException("Independent site could not reserve capacity after primary commit.");
var abortId = Guid.Parse(abandoned.UploadId);
var abortContent = "discard only this synthetic stage\n"u8.ToArray();
Require((await Stage(restarted, secondFacility, abortId,
    new ArtifactPartV2(1, abortContent.Length, WireJson.Sha256(abortContent)), abortContent)).Status == 204, "Stage before abort did not persist.");
Require((await restarted.AbortAsync(secondFacility.Fingerprint, abortId, cancellation)).Status == 204, "Abort did not close staging safely.");
foreach (var site in new[] { primary, secondFacility })
{
    await site.ExecuteAsync(admin, """
        UPDATE dc.artifact_cleanup SET due_at=clock_timestamp()-interval '1 second'
        WHERE tenant_id=@tenant AND facility_id=@facility
        """, cancellation);
}

var scopeWorker = new ArtifactWorker(new ArtifactMaintenanceStore(workerPool), concreteObjects,
    new ClamAvArtifactScanner(new IPEndPoint(IPAddress.Loopback, 3310)), Guid.NewGuid());
Require(await scopeWorker.CleanupOneAsync(secondFacility.Scope, cancellation) &&
    await scopeWorker.CleanupOneAsync(primary.Scope, cancellation), "Scoped orphan cleanup did not complete.");
for (var pass = 0; pass < 3 && await scopeWorker.CleanupOneAsync(primary.Scope, cancellation); pass++)
{
}
Require((await scopeWorker.ReconcileAsync(primary.Scope, rawId, cancellation)).Valid,
    "Staging cleanup removed retained evidence or an immutable version no longer reconciles.");
Require(await primary.ScalarAsync<long>(admin, "SELECT reserved_bytes FROM dc.artifact_quota WHERE tenant_id=@tenant", cancellation) == 0,
    "Cleanup did not release only staging quota.");
Console.WriteLine("PASS scoped abort, staging cleanup, retained-object reconciliation and released staging quota.");
await using var restoredAdmin = PrivateDb("DC_ARTIFACT_TEST_ADMIN", "dc_artifact_smoke_restore");
await using var restoredWorkerDb = PrivateDb("DC_ARTIFACT_TEST_WORKER", "dc_artifact_smoke_restore");
var restoredWorker = new ArtifactWorker(new ArtifactMaintenanceStore(restoredWorkerDb), concreteObjects,
    new ClamAvArtifactScanner(new IPEndPoint(IPAddress.Loopback, 3310)), Guid.NewGuid());
Require(!(await restoredWorker.ReconcileAsync(primary.Scope, rawId, cancellation)).Valid,
    "The older database snapshot invented a receipt absent on restore.");
await primary.ExecuteAsync(restoredAdmin, """
    UPDATE dc.artifact_upload SET expires_at=clock_timestamp()-interval '1 second'
    WHERE tenant_id=@tenant AND facility_id=@facility AND upload_id=@upload
    """, cancellation, ("upload", uploadId));
Require(await restoredWorker.CleanupOneAsync(primary.Scope, cancellation), "Older scoped stage did not expire.");
await primary.ExecuteAsync(restoredAdmin, """
    UPDATE dc.artifact_cleanup SET due_at=clock_timestamp()-interval '1 second'
    WHERE tenant_id=@tenant AND facility_id=@facility AND upload_id=@upload
    """, cancellation, ("upload", uploadId));
Require(await restoredWorker.CleanupOneAsync(primary.Scope, cancellation),
    "The restored catalog did not reconcile its staged keys.");
Require(await primary.ScalarAsync<long>(restoredAdmin, "SELECT reserved_bytes FROM dc.artifact_quota WHERE tenant_id=@tenant", cancellation) > 0 &&
    (await scopeWorker.ReconcileAsync(primary.Scope, rawId, cancellation)).Valid,
    "Cleanup after database restore removed protected evidence or released its quota.");
Console.WriteLine("PASS a real older PostgreSQL snapshot cannot delete the protected object while its receipt reference is unresolved.");
return postgresOnly || scannerSocket is { Length: > 0 } ? 0 : 3;

async Task<ArtifactOutcome<object>> Stage(ArtifactIngress service, SyntheticSite site, Guid upload, ArtifactPartV2 part, byte[] exactly)
{
    await using var stream = new MemoryStream(exactly, writable: false);
    return await service.StagePartAsync(site.Fingerprint, upload, part, stream, cancellation);
}

static async Task DisposedCommand(NpgsqlDataSource db, string sql, CancellationToken cancellationToken)
{
    await using var command = db.CreateCommand(sql);
    await command.ExecuteNonQueryAsync(cancellationToken);
}

static void Require(bool condition, string reason)
{
    if (!condition)
    {
        throw new InvalidOperationException(reason);
    }
}

internal sealed class LoseAfterAssembly(IArtifactObjectStore inner) : IArtifactObjectStore
{
    private bool loss = true;
    public Task<ArtifactObjectVersion> StagePartAsync(string key, byte[] bytes, string sha, CancellationToken cancellationToken) =>
        inner.StagePartAsync(key, bytes, sha, cancellationToken);

    public async Task<ArtifactObjectVersion> AssembleAsync(
        string key, IReadOnlyList<ArtifactObjectVersion> parts, long length, CancellationToken cancellationToken)
    {
        var actual = await inner.AssembleAsync(key, parts, length, cancellationToken);
        if (loss)
        {
            loss = false;
            throw new IOException("Synthetic object response lost after physical assembly.");
        }

        return actual;
    }

    public Task<ArtifactObjectRead> OpenAsync(ArtifactObjectVersion version, CancellationToken cancellationToken) =>
        inner.OpenAsync(version, cancellationToken);
    public Task ProtectCandidateAsync(ArtifactObjectVersion version, CancellationToken cancellationToken) =>
        inner.ProtectCandidateAsync(version, cancellationToken);
    public Task<bool> IsProtectedCandidateAsync(string key, CancellationToken cancellationToken) =>
        inner.IsProtectedCandidateAsync(key, cancellationToken);
    public Task DeleteStageAsync(string key, CancellationToken cancellationToken) => inner.DeleteStageAsync(key, cancellationToken);
}

internal sealed class LocalObjectFixture : IArtifactObjectStore
{
    private readonly ConcurrentDictionary<string, (ArtifactObjectVersion Version, byte[] Bytes)> contents = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ArtifactObjectVersion> pinned = new(StringComparer.Ordinal);

    public Task<ArtifactObjectVersion> StagePartAsync(string key, byte[] bytes, string sha, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (WireJson.Sha256(bytes) != sha)
        {
            throw new ArtifactObjectIntegrityException();
        }

        return Task.FromResult(Store(key, bytes));
    }

    public async Task<ArtifactObjectVersion> AssembleAsync(
        string key, IReadOnlyList<ArtifactObjectVersion> parts, long byteLength, CancellationToken cancellationToken)
    {
        await using var body = new MemoryStream();
        foreach (var part in parts)
        {
            using var input = await OpenAsync(part, cancellationToken);
            await input.Contents.CopyToAsync(body, cancellationToken);
        }

        if (body.Length != byteLength)
        {
            throw new ArtifactObjectIntegrityException();
        }

        return Store(key, body.ToArray());
    }

    public Task<ArtifactObjectRead> OpenAsync(ArtifactObjectVersion version, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!contents.TryGetValue(version.Key, out var stored) || stored.Version != version)
        {
            throw new ArtifactObjectMissingException();
        }

        var stream = new MemoryStream(stored.Bytes, writable: false);
        return Task.FromResult(new ArtifactObjectRead(stream, stream));
    }

    public Task ProtectCandidateAsync(ArtifactObjectVersion version, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (pinned.GetOrAdd(version.Key, version) != version)
        {
            throw new ArtifactObjectIntegrityException();
        }

        return Task.CompletedTask;
    }

    public Task<bool> IsProtectedCandidateAsync(string key, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(pinned.ContainsKey(key));
    }

    public Task DeleteStageAsync(string key, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (pinned.ContainsKey(key))
        {
            throw new ArtifactObjectIntegrityException();
        }

        contents.TryRemove(key, out _);
        return Task.CompletedTask;
    }

    private ArtifactObjectVersion Store(string key, byte[] bytes)
    {
        var stored = contents.GetOrAdd(key, _ => (new ArtifactObjectVersion(key, Guid.NewGuid().ToString("D"), bytes.LongLength),
            (byte[])bytes.Clone()));
        if (!stored.Bytes.AsSpan().SequenceEqual(bytes))
        {
            throw new ArtifactObjectIntegrityException();
        }

        return stored.Version;
    }
}

internal sealed class SyntheticSite(Guid tenant)
{
    private readonly Guid facility = Guid.NewGuid();
    private readonly Guid gateway = Guid.NewGuid();
    private readonly Guid assignment = Guid.NewGuid();
    private readonly Guid device = Guid.NewGuid();
    private static readonly string Profile = new('1', 64);

    public Guid Tenant => tenant;
    public string Fingerprint => WireJson.Sha256(gateway.ToByteArray());
    public ArtifactSite Scope => new(tenant, facility);

    public ArtifactInitV2 Artifact(byte[] bytes, long sequence) => new("2.0", Guid.NewGuid().ToString("D"),
        gateway.ToString("D"), assignment.ToString("D"), "1", sequence.ToString(CultureInfo.InvariantCulture),
        device.ToString("D"), Profile, Guid.NewGuid().ToString("D"), WireJson.Utc(DateTimeOffset.UtcNow),
        "application/octet-stream", bytes.LongLength, WireJson.Sha256(bytes), Guid.NewGuid().ToString("D"));

    public RawEnvelope V1(long sequence)
    {
        var bytes = "DC1|MID=V1-COMPAT|CTX=SYNTHETIC|R=1.0|L=2.00\n"u8.ToArray();
        return new RawEnvelope("1.0", Guid.NewGuid().ToString("D"), gateway.ToString("D"), assignment.ToString("D"),
            "1", sequence.ToString(CultureInfo.InvariantCulture), device.ToString("D"), Profile, Guid.NewGuid().ToString("D"),
            WireJson.Utc(DateTimeOffset.UtcNow), "dc.sim.line.v1", "text/plain", "V1-COMPAT", bytes.Length,
            WireJson.Sha256(bytes), Convert.ToBase64String(bytes));
    }

    public Task ProvisionAsync(NpgsqlDataSource pool, long bytes, CancellationToken cancellationToken) =>
        ExecuteAsync(pool, """
            INSERT INTO dc.facility (tenant_id,facility_id) VALUES (@tenant,@facility);
            INSERT INTO dc.gateway_identity (tenant_id,facility_id,gateway_id,fingerprint)
                VALUES (@tenant,@facility,@gateway,@fingerprint);
            INSERT INTO dc.assignment (tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,profile_lock,active)
                VALUES (@tenant,@facility,@assignment,1,@gateway,@device,@profile,true);
            INSERT INTO dc.artifact_quota (tenant_id,byte_limit,upload_limit)
                VALUES (@tenant,@maximum,1) ON CONFLICT DO NOTHING;
            INSERT INTO dc.worker_scope_grant (worker_name,tenant_id,facility_id)
                VALUES ('dc_artifact_test_worker',@tenant,@facility)
            """, cancellationToken, ("gateway", gateway), ("fingerprint", Fingerprint), ("assignment", assignment),
            ("device", device), ("profile", Profile), ("maximum", bytes));

    public async Task ExecuteAsync(NpgsqlDataSource pool, string sql, CancellationToken cancellationToken,
        params (string, object)[] args) => await QueryAsync(pool, sql, async cmd => await cmd.ExecuteNonQueryAsync(cancellationToken), cancellationToken, args);

    public Task<T?> ScalarAsync<T>(NpgsqlDataSource pool, string sql, CancellationToken cancellationToken) =>
        QueryAsync<T?>(pool, sql, async cmd => await cmd.ExecuteScalarAsync(cancellationToken) is T value ? value : default, cancellationToken);

    private async Task<T> QueryAsync<T>(NpgsqlDataSource pool, string sql, Func<NpgsqlCommand, Task<T>> execute,
        CancellationToken cancellationToken, params (string, object)[] args)
    {
        await using var connection = await pool.OpenConnectionAsync(cancellationToken);
        await using var tx = await connection.BeginTransactionAsync(cancellationToken);
        await using var bind = new NpgsqlCommand("SELECT set_config('dc.tenant_id', @tenant::text, true), set_config('dc.facility_id', @facility::text, true)",
            connection, tx);
        bind.Parameters.AddWithValue("tenant", tenant);
        bind.Parameters.AddWithValue("facility", facility);
        await bind.ExecuteNonQueryAsync(cancellationToken);

        await using var command = new NpgsqlCommand(sql, connection, tx);
        command.Parameters.AddWithValue("tenant", tenant);
        command.Parameters.AddWithValue("facility", facility);
        foreach (var (name, value) in args)
        {
            command.Parameters.AddWithValue(name, value);
        }

        var result = await execute(command);
        await tx.CommitAsync(cancellationToken);
        return result;
    }
}
