using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Npgsql;

if (args is [EdgeAckCrashProbe.ChildArgument])
{
    await EdgeAckCrashProbe.RunChildAsync();
    return;
}

if (args.Length != 1)
    throw new ArgumentException("Supply the built cloud API DLL path.");

var adminDsn = Required("DC_TEST_PG_ADMIN");
var runtimeDsn = Required("DC_TEST_PG_INGRESS");
var fixture = JsonSerializer.Deserialize<RawEnvelope>(
    File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "raw-envelope.v1.json")), WireJson.Options)!;

using var ca = CreateAuthority("Device Connect synthetic CA");
using var foreignCa = CreateAuthority("Device Connect untrusted test CA");
using var server = Issue(ca, "localhost", true);
using var deviceA = Issue(ca, "synthetic gateway A", false);
using var deviceB = Issue(ca, "synthetic gateway B", false);
using var replacementDevice = Issue(ca, "synthetic successor gateway", false);
using var untrusted = Issue(foreignCa, "untrusted gateway", false);
using var unmapped = Issue(ca, "unmapped gateway", false);

var laneA = new Lane(Guid.NewGuid(), Guid.NewGuid(), Guid.Parse(fixture.GatewayId),
    Guid.Parse(fixture.AssignmentId), Guid.Parse(fixture.DeviceId));
var laneB = new Lane(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
await using var admin = new NpgsqlConnection(adminDsn);
await admin.OpenAsync();
await Execute("CREATE ROLE dc_ingress NOLOGIN NOBYPASSRLS");
await Execute(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "001_ingress.sql")));
var runtimeRole = new NpgsqlConnectionStringBuilder(runtimeDsn).Username ??
    throw new InvalidOperationException("Runtime connection must specify a separate precreated user.");
await Execute("GRANT dc_ingress TO " + new NpgsqlCommandBuilder().QuoteIdentifier(runtimeRole));
await Seed(laneA, deviceA);
await Seed(laneB, deviceB);

var directory = Directory.CreateTempSubdirectory("dc-ingress-test-");
try
{
    var caPath = Path.Combine(directory.FullName, "ca.pem");
    var serverPath = Path.Combine(directory.FullName, "server.pfx");
    var pfxPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    File.WriteAllText(caPath, ca.ExportCertificatePem());
    File.WriteAllBytes(serverPath, server.Export(X509ContentType.Pfx, pfxPassword));
    using var api = StartApi(args[0], runtimeDsn, caPath, serverPath, pfxPassword);
    try
    {
        var baseAddress = await ReadAddress(api);
        using var a = Client(baseAddress, deviceA);
        using var b = Client(baseAddress, deviceB);
        using var replacement = Client(baseAddress, replacementDevice);
        using var unknown = Client(baseAddress, unmapped);
        using var invalid = Client(baseAddress, untrusted);
        using var anonymous = Client(baseAddress, null);

        await RefuseTls(invalid);
        await RefuseTls(anonymous);
        await Expect(unknown.GetAsync("/api/v1/edge/assignments"), HttpStatusCode.Unauthorized);
        var list = await a.GetFromJsonAsync<ActiveAssignment[]>("/api/v1/edge/assignments", WireJson.Options);
        Check(list is [{ ExpectedSequence: "1", Generation: "1" }] && list[0].AssignmentId == fixture.AssignmentId,
            "only the authenticated lane appears");

        await Expect(Post(a, fixture with { Sequence = "2" }), HttpStatusCode.Conflict, "SEQUENCE_GAP");

        // All refusals use the authenticated lane's current head and new identities.
        (Func<RawEnvelope, Task<HttpResponseMessage>> Send, HttpStatusCode Status, string Code)[] refusals =
        [
            (record => Post(a, record with { PayloadSha256 = new string('0', 64) }),
                HttpStatusCode.UnprocessableEntity, "HASH_OR_LENGTH_MISMATCH"),
            (record => Post(a, record with { ByteLength = record.ByteLength + 1 }),
                HttpStatusCode.UnprocessableEntity, "HASH_OR_LENGTH_MISMATCH"),
            (record => Post(a, record with { SchemaVersion = "2.0" }),
                HttpStatusCode.BadRequest, "UNSUPPORTED_SCHEMA"),
            (record => PostBody(a, JsonSerializer.Serialize(record, WireJson.Options)[..^1]),
                HttpStatusCode.BadRequest, "INVALID_ENVELOPE"),
            (record =>
            {
                // Valid JSON and envelope. Exact Content-Length exceeds the wire limit by one byte.
                var json = JsonSerializer.Serialize(record, WireJson.Options);
                return PostBody(a, json + new string(' ', WireJson.MaxEnvelopeBytes + 1 - Encoding.UTF8.GetByteCount(json)));
            }, HttpStatusCode.RequestEntityTooLarge, "PAYLOAD_TOO_LARGE"),
            (record => Post(a, record with { ProfileLockSha256 = new string('2', 64) }),
                HttpStatusCode.UnprocessableEntity, "PROFILE_LOCK_MISMATCH")
        ];
        foreach (var refusal in refusals)
        {
            var rejected = fixture with { RawId = Guid.NewGuid().ToString("D") };
            await Expect(refusal.Send(rejected), refusal.Status, refusal.Code);
            await Expect(a.GetAsync(ReceiptPath(rejected.RawId)), HttpStatusCode.NotFound, "NOT_FOUND");
            var current = await a.GetFromJsonAsync<ActiveAssignment[]>("/api/v1/edge/assignments", WireJson.Options);
            Check(current is [{ ExpectedSequence: "1" }] && current[0].AssignmentId == fixture.AssignmentId,
                $"{refusal.Code} leaves the authenticated lane head unchanged");
        }
        Check((bool)(await Scalar("""
            SELECT NOT EXISTS (SELECT FROM dc.raw_record WHERE tenant_id = @tenant)
                AND NOT EXISTS (SELECT FROM dc.receipt WHERE tenant_id = @tenant)
                AND NOT EXISTS (SELECT FROM dc.parse_job WHERE tenant_id = @tenant)
            """, ("tenant", laneA.Tenant)))!, "HTTP refusals leave no raw rows, receipts or parse jobs");

        await Execute("""
            CREATE FUNCTION dc.test_fail_job() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'synthetic transaction failure'; END
            $$;
            CREATE TRIGGER test_fail_job BEFORE INSERT ON dc.parse_job
                FOR EACH ROW EXECUTE FUNCTION dc.test_fail_job();
            """);
        await Expect(Post(a, fixture), HttpStatusCode.ServiceUnavailable, "STORAGE_UNAVAILABLE");
        await Expect(a.GetAsync(ReceiptPath(fixture.RawId)), HttpStatusCode.NotFound);
        Check(await Scalar("""
            SELECT NOT EXISTS (SELECT FROM dc.raw_record WHERE raw_id=@raw)
                AND NOT EXISTS (SELECT FROM dc.receipt WHERE raw_id=@raw)
                AND NOT EXISTS (SELECT FROM dc.parse_job WHERE raw_id=@raw)
            """, ("raw", Guid.Parse(fixture.RawId))) is true, "failed job insert rolled back all three rows");
        Check((long)(await Scalar("SELECT expected_sequence FROM dc.assignment WHERE tenant_id = @tenant",
            ("tenant", laneA.Tenant)))! == 1, "failure leaves the lane head unchanged");
        await Execute("DROP TRIGGER test_fail_job ON dc.parse_job; DROP FUNCTION dc.test_fail_job()");

        var replies = await Task.WhenAll(Post(a, fixture), Post(a, fixture));
        Check(replies.Count(reply => reply.StatusCode == HttpStatusCode.Created) == 1 &&
              replies.Count(reply => reply.StatusCode == HttpStatusCode.OK) == 1,
            "concurrent retry has one commit and one existing receipt");
        var receipts = await Task.WhenAll(replies.Select(async response =>
        {
            using (response)
                return await response.Content.ReadFromJsonAsync<RawReceipt>(WireJson.Options);
        }));
        Check(receipts[0] is { } first && first == receipts[1] && first.Matches(fixture), "same stable receipt");
        var fromLookup = await a.GetFromJsonAsync<RawReceipt>(ReceiptPath(fixture.RawId), WireJson.Options);
        Check(fromLookup == receipts[0], "reconciliation returns the original receipt");
        await Expect(Post(a, fixture with { ReceivedAtUtc = "2027-01-01T03:25:06.000Z" }),
            HttpStatusCode.Conflict, "RAW_ID_CONFLICT");
        byte[] changed = [.. fixture.DecodePayload(), (byte)' '];
        await Expect(Post(a, fixture with
        {
            ByteLength = changed.Length,
            PayloadSha256 = WireJson.Sha256(changed),
            PayloadBase64 = Convert.ToBase64String(changed)
        }), HttpStatusCode.Conflict, "RAW_ID_CONFLICT");
        Check(await a.GetFromJsonAsync<RawReceipt>(ReceiptPath(fixture.RawId), WireJson.Options) == receipts[0],
            "same-ID conflicts leave the original receipt unchanged");
        Check(await Scalar("""
            SELECT payload=@payload AND envelope->>'receivedAtUtc'=@received FROM dc.raw_record WHERE raw_id=@raw
            """, ("raw", Guid.Parse(fixture.RawId)), ("payload", fixture.DecodePayload()), ("received", fixture.ReceivedAtUtc)) is true,
            "same-ID conflicts leave original bytes and the immutable timestamp unchanged");
        await Expect(Post(a, fixture with { RawId = Guid.NewGuid().ToString() }),
            HttpStatusCode.Conflict, "SEQUENCE_CONFLICT");
        await Expect(b.GetAsync(ReceiptPath(fixture.RawId)), HttpStatusCode.NotFound);
        await Expect(Post(b, fixture), HttpStatusCode.Forbidden);

        var beat = new GatewayHeartbeat(fixture.GatewayId, "1.0.0", WireJson.Utc(DateTimeOffset.UtcNow),
            0, 0, null, 1024, [new(fixture.AssignmentId, "1", "CONNECTED", 0, null, null)]);
        await Expect(a.PostAsJsonAsync("/api/v1/edge/heartbeat", beat, WireJson.Options), HttpStatusCode.NoContent);

        Check((long)(await Scalar("""
            SELECT count(*) FROM dc.raw_record JOIN dc.receipt USING (tenant_id, facility_id, raw_id)
            JOIN dc.parse_job USING (tenant_id, facility_id, raw_id)
            WHERE tenant_id = @tenant AND payload = @payload
            """, ("tenant", laneA.Tenant), ("payload", fixture.DecodePayload())))! == 1, "atomic raw, receipt and parse job");
        await VerifyRuntimeScope(runtimeDsn, laneA, laneB);

        var crashLane = new LaneIdentity(laneB.Tenant, laneB.Gateway, laneB.Assignment, 1,
            laneB.Device, fixture.ProfileLockSha256);
        await EdgeAckCrashProbe.RunAsync(b, crashLane, fixture.DecodePayload(), directory.FullName);

        var lostReply = fixture with { RawId = Guid.NewGuid().ToString("D"), Sequence = "2" };
        var originalLostReceipt = await DropCommittedResponseAsync(a, lostReply);
        var afterLoss = await a.GetFromJsonAsync<RawReceipt>(ReceiptPath(lostReply.RawId), WireJson.Options);
        using (var recover = await Post(a, lostReply))
        {
            var replay = await recover.Content.ReadFromJsonAsync<RawReceipt>(WireJson.Options);
            Check(recover.StatusCode == HttpStatusCode.OK && afterLoss == originalLostReceipt && replay == originalLostReceipt,
                "the exact receipt survives client-side response loss, lookup and retry");
        }

        var contenders = new[] { Guid.NewGuid(), Guid.NewGuid() }.Select(id => fixture with
            { RawId = id.ToString("D"), Sequence = "3" }).ToArray();
        var race = await Task.WhenAll(contenders.Select(record => Post(a, record)));
        try
        {
            var winner = Array.FindIndex(race, response => response.StatusCode == HttpStatusCode.Created);
            Check(winner is 0 or 1, "one distinct raw ID won the current sequence");
            var loser = 1 - winner;
            await Expect(Task.FromResult(race[loser]), HttpStatusCode.Conflict, "SEQUENCE_CONFLICT");
            var winnerReceipt = await a.GetFromJsonAsync<RawReceipt>(ReceiptPath(contenders[winner].RawId), WireJson.Options);
            Check(winnerReceipt is not null && winnerReceipt.Matches(contenders[winner]), "winner retained the exact distinct record");
            await Expect(a.GetAsync(ReceiptPath(contenders[loser].RawId)), HttpStatusCode.NotFound);
            var afterRace = await a.GetFromJsonAsync<ActiveAssignment[]>("/api/v1/edge/assignments", WireJson.Options);
            Check(afterRace is [{ ExpectedSequence: "4" }], "distinct concurrent writes advance the head exactly once");
        }
        finally
        {
            foreach (var response in race)
                response.Dispose();
        }

        await IngressLaneProgression.VerifyAsync(admin, adminDsn, runtimeDsn, laneA.Tenant, laneA.Facility,
            WireJson.Sha256(deviceA.RawData), fixture);

        var successor = Guid.NewGuid();
        (string, object)[] binding = [("tenant", laneA.Tenant), ("facility", laneA.Facility), ("gateway", successor),
            ("assignment", laneA.Assignment), ("device", laneA.Device), ("profile", fixture.ProfileLockSha256)];
        await Execute("INSERT INTO dc.gateway_identity (tenant_id,facility_id,gateway_id,fingerprint) VALUES (@tenant,@facility,@gateway,@fingerprint)",
            [..binding, ("fingerprint", WireJson.Sha256(replacementDevice.RawData))]);
        const string activate = """
            INSERT INTO dc.assignment (tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,profile_lock,active)
            VALUES (@tenant,@facility,@assignment,2,@gateway,@device,@profile,true)
            """;
        try
        {
            await Execute(activate, binding);
            throw new InvalidOperationException("Database admitted two active owners.");
        }
        catch (PostgresException error) when (error.SqlState == PostgresErrorCodes.UniqueViolation && error.ConstraintName == "assignment_active_device") { }
        await Execute("UPDATE dc.assignment SET active=false WHERE tenant_id=@tenant AND assignment_id=@assignment AND generation=1;\n" + activate,
            binding);
        Check(await a.GetFromJsonAsync<RawReceipt>(ReceiptPath(fixture.RawId), WireJson.Options) == receipts[0],
            "former gateway can still reconcile its exact historical receipt");
        var currentBinding = await replacement.GetFromJsonAsync<ActiveAssignment[]>("/api/v1/edge/assignments", WireJson.Options);
        Check(currentBinding is [{ ExpectedSequence: "1", Generation: "2" }], "successor owns only the active generation");
        await Expect(replacement.GetAsync(ReceiptPath(fixture.RawId)), HttpStatusCode.NotFound);
        using (var formerReplay = await Post(a, fixture))
            Check(formerReplay.StatusCode == HttpStatusCode.OK &&
                  await formerReplay.Content.ReadFromJsonAsync<RawReceipt>(WireJson.Options) == receipts[0],
                "the former owner replays only its exact historical receipt");
        await Expect(Post(a, fixture with { RawId = Guid.NewGuid().ToString(), Sequence = "4" }),
            HttpStatusCode.Conflict, "STALE_GENERATION");
        await Execute("UPDATE dc.gateway_identity SET revoked_at = clock_timestamp() WHERE tenant_id = @tenant",
            ("tenant", laneA.Tenant));
        await Expect(a.GetAsync(ReceiptPath(fixture.RawId)), HttpStatusCode.Unauthorized);
        await Expect(Post(a, fixture), HttpStatusCode.Unauthorized);
        Console.WriteLine("Device Connect PostgreSQL and mTLS ingress smoke passed.");
    }
    finally
    {
        if (!api.HasExited)
            api.Kill(entireProcessTree: true);
        await api.WaitForExitAsync();
    }
}
finally
{
    directory.Delete(recursive: true);
}

async Task Seed(Lane lane, X509Certificate2 certificate)
{
    await Execute("""
        INSERT INTO dc.facility VALUES (@tenant, @facility);
        INSERT INTO dc.gateway_identity VALUES (@tenant, @facility, @gateway, @fingerprint, null);
        INSERT INTO dc.assignment
            (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock, active)
        VALUES (@tenant, @facility, @assignment, 1, @gateway, @device, @profile, true)
        """, ("tenant", lane.Tenant), ("facility", lane.Facility), ("gateway", lane.Gateway),
        ("fingerprint", WireJson.Sha256(certificate.RawData)), ("assignment", lane.Assignment),
        ("device", lane.Device), ("profile", fixture.ProfileLockSha256));
}

async Task Execute(string sql, params (string Name, object Value)[] parameters)
{
    await using var command = new NpgsqlCommand(sql, admin);
    foreach (var (name, value) in parameters)
        command.Parameters.AddWithValue(name, value);
    await command.ExecuteNonQueryAsync();
}

async Task<object?> Scalar(string sql, params (string Name, object Value)[] parameters)
{
    await using var command = new NpgsqlCommand(sql, admin);
    foreach (var (name, value) in parameters)
        command.Parameters.AddWithValue(name, value);
    return await command.ExecuteScalarAsync();
}

static async Task VerifyRuntimeScope(string dsn, Lane laneA, Lane laneB)
{
    var options = new NpgsqlConnectionStringBuilder(dsn) { MaxPoolSize = 1 };
    await using var dataSource = NpgsqlDataSource.Create(options.ConnectionString);
    await using (var first = await dataSource.OpenConnectionAsync())
    {
        await using var transaction = await first.BeginTransactionAsync();
        await using var scope = new NpgsqlCommand("""
            SELECT set_config('dc.tenant_id', @tenant, true), set_config('dc.facility_id', @facility, true)
            """, first, transaction);
        scope.Parameters.AddWithValue("tenant", laneA.Tenant.ToString());
        scope.Parameters.AddWithValue("facility", laneA.Facility.ToString());
        await scope.ExecuteNonQueryAsync();
        await using var read = new NpgsqlCommand("SELECT tenant_id FROM dc.raw_record", first, transaction);
        Check((Guid?)await read.ExecuteScalarAsync() == laneA.Tenant, "only the scoped tenant is visible");
        await transaction.CommitAsync();
    }
    await using var second = await dataSource.OpenConnectionAsync();
    await using var unscoped = new NpgsqlCommand("SELECT count(*) FROM dc.raw_record", second);
    Check((long)(await unscoped.ExecuteScalarAsync())! == 0, "connection pool has no residual scope");
    await using var other = new NpgsqlCommand("""
        SELECT set_config('dc.tenant_id', @tenant, false), set_config('dc.facility_id', @facility, false);
        SELECT count(*) FROM dc.raw_record;
        """, second);
    other.Parameters.AddWithValue("tenant", laneB.Tenant.ToString());
    other.Parameters.AddWithValue("facility", laneB.Facility.ToString());
    await using var results = await other.ExecuteReaderAsync();
    await results.ReadAsync();
    Check(await results.NextResultAsync() && await results.ReadAsync() && results.GetInt64(0) == 0, "tenant B cannot query tenant A");
}

HttpClient Client(Uri address, X509Certificate2? certificate)
{
    var handler = new HttpClientHandler
    {
        AllowAutoRedirect = false,
        ServerCertificateCustomValidationCallback = (_, presented, _, errors) =>
            presented is not null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None &&
            SHA256.HashData(presented.RawData).AsSpan().SequenceEqual(SHA256.HashData(server.RawData))
    };
    if (certificate is not null)
        handler.ClientCertificates.Add(certificate);
    return new(handler) { BaseAddress = address, Timeout = TimeSpan.FromSeconds(8) };
}

static Task<HttpResponseMessage> Post(HttpClient http, RawEnvelope envelope) =>
    http.PostAsJsonAsync("/api/v1/edge/raw-records", envelope, WireJson.Options);

static async Task<RawReceipt> DropCommittedResponseAsync(HttpClient upstream, RawEnvelope fixture)
{
    var builder = WebApplication.CreateSlimBuilder();
    builder.Logging.ClearProviders();
    builder.WebHost.UseUrls("http://127.0.0.1:0");
    await using var fault = builder.Build();
    var committed = new TaskCompletionSource<RawReceipt?>(TaskCreationOptions.RunContinuationsAsynchronously);
    fault.MapPost("/api/v1/edge/raw-records", async (HttpContext context) =>
    {
        var received = await context.Request.ReadFromJsonAsync<RawEnvelope>(WireJson.Options);
        if (received is null || received != fixture)
            return Results.BadRequest();
        using var forwarded = await Post(upstream, received);
        if (forwarded.StatusCode != HttpStatusCode.Created)
            return Results.StatusCode((int)forwarded.StatusCode);
        committed.SetResult(await forwarded.Content.ReadFromJsonAsync<RawReceipt>(WireJson.Options));
        context.Abort();
        return Results.Empty;
    });
    await fault.StartAsync();
    using var client = new HttpClient { BaseAddress = new Uri(fault.Urls.Single()), Timeout = TimeSpan.FromSeconds(8) };
    try
    {
        using var unexpected = await Post(client, fixture);
        throw new InvalidOperationException($"The requester received HTTP {(int)unexpected.StatusCode} after response loss.");
    }
    catch (HttpRequestException error) when (error.HttpRequestError == HttpRequestError.ResponseEnded ||
        error.InnerException?.InnerException is SocketException { SocketErrorCode: SocketError.ConnectionReset }) { }
    if (!committed.Task.IsCompletedSuccessfully || committed.Task.Result is not { } receipt || !receipt.Matches(fixture))
        throw new InvalidOperationException("The proxy did not receive the exact mTLS receipt before closing the requester connection.");
    return receipt;
}

static async Task<HttpResponseMessage> PostBody(HttpClient http, string json)
{
    using var body = new StringContent(json, Encoding.UTF8, "application/json");
    return await http.PostAsync("/api/v1/edge/raw-records", body);
}

static string ReceiptPath(string id) => $"/api/v1/edge/raw-records/{id}/receipt";

static async Task Expect(Task<HttpResponseMessage> task, HttpStatusCode expected, string? code = null)
{
    using var response = await task;
    Check(response.StatusCode == expected, $"expected {(int)expected}, received {(int)response.StatusCode}");
    if (code is not null)
    {
        using var body = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
        Check(body.RootElement.GetProperty("code").GetString() == code, $"problem code {code}");
    }
}

static async Task RefuseTls(HttpClient client)
{
    try
    {
        using var unexpected = await client.GetAsync("/api/v1/edge/assignments");
        throw new InvalidOperationException("TLS accepted an unauthorized certificate.");
    }
    catch (HttpRequestException) { }
}

static X509Certificate2 CreateAuthority(string name)
{
    using var key = RSA.Create(2048);
    var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
    return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(2));
}

static X509Certificate2 Issue(X509Certificate2 ca, string name, bool server)
{
    using var key = RSA.Create(2048);
    var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
    {
        new(server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2")
    }, true));
    if (server)
    {
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
    }
    using var issued = request.Create(ca, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1),
        RandomNumberGenerator.GetBytes(16));
    return issued.CopyWithPrivateKey(key);
}

static Process StartApi(string dll, string dsn, string caPath, string serverPath, string password)
{
    var info = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
    {
        UseShellExecute = false,
        RedirectStandardOutput = true
    };
    info.ArgumentList.Add(Path.GetFullPath(dll));
    info.Environment["DC_INGRESS_DATABASE"] = dsn;
    info.Environment["DC_CLIENT_CA"] = caPath;
    info.Environment["DC_SERVER_PFX"] = serverPath;
    info.Environment["DC_SERVER_PFX_PASSWORD"] = password;
    info.Environment["DC_INGRESS_BIND_ADDRESS"] = "127.0.0.1";
    info.Environment["DC_INGRESS_PORT"] = "0";
    info.Environment["Logging__LogLevel__Default"] = "Warning";
    info.Environment["Logging__LogLevel__Microsoft.Hosting.Lifetime"] = "Information";
    return Process.Start(info) ?? throw new InvalidOperationException("Could not launch the API.");
}

static async Task<Uri> ReadAddress(Process api)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
    const string prefix = "Now listening on: ";
    while (await api.StandardOutput.ReadLineAsync(timeout.Token) is { } line)
    {
        var index = line.IndexOf(prefix, StringComparison.Ordinal);
        if (index >= 0)
            return new Uri(line[(index + prefix.Length)..]);
    }
    throw new InvalidOperationException("Cloud API exited before opening its HTTPS listener.");
}

static string Required(string variable) =>
    Environment.GetEnvironmentVariable(variable) ?? throw new InvalidOperationException($"Missing {variable}.");

static void Check(bool condition, string detail)
{
    if (!condition)
        throw new InvalidOperationException($"Failed assertion: {detail}.");
}

internal sealed record Lane(Guid Tenant, Guid Facility, Guid Gateway, Guid Assignment, Guid Device);
