using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Receipts;
using Microsoft.AspNetCore.Http;
using Npgsql;

using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
var ct = timeout.Token;
var connectionString = Environment.GetEnvironmentVariable("DC_TEST_PG_ADMIN")
    ?? throw new InvalidOperationException("A disposable PostgreSQL database is required.");
await using var admin = new NpgsqlConnection(connectionString);
await admin.OpenAsync(ct);
await Execute("""
    CREATE ROLE dc_ingress NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_control NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_worker NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_artifact_worker NOLOGIN NOBYPASSRLS;
    CREATE ROLE capture_fixture_relay LOGIN NOBYPASSRLS
    """);
foreach (var migration in new[] { "001_ingress.sql", "002_parse.sql", "003_review.sql", "005_issuance.sql", "006_artifacts.sql",
    "007_ownership.sql", "009_capture_commands.sql", "010_v2_parsing.sql", "012_capture_policy.sql",
    "014_canonical_capture.sql", "015_relay_handoff.sql", "017_relay_application_receipt.sql" })
    await Execute(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, migration), ct));
await Execute("GRANT dc_relay TO capture_fixture_relay");

var login = new NpgsqlConnectionStringBuilder(connectionString) { Username = "capture_fixture_relay" }.ConnectionString;
await using var database = NpgsqlDataSource.Create(login);
var store = new RelayStore(database);

using var target = Certificate();
using var attacker = Certificate();
using var client = Certificate(clientPurpose: true);
using var otherClient = Certificate(clientPurpose: true);
var site = await Seed(client, target);
var foreign = await Seed(otherClient, target);
var receipt = Draft(site);

Expect(await Submit(site, receipt, target), 404);
Expect(await store.HandoffAsync(site.Certificate, site.Route, site.Event,
    new("2.0", site.Handoff, site.Result, 1, site.Digest, "1"), ct), 201);
Check(await Count(site) == 0, "durable handoff is not an application outcome");
await Task.Delay(10, ct);
receipt = Draft(site);
var valid = Sign(receipt, target);
var exact = valid.Encode();

Check(RelayTargetReceiptSubmissionV2.Decode(exact) == valid, "canonical wrapper round trips");
Check(RelayTargetReceiptSubmissionV2.Decode([.. exact, (byte)' ']) is null, "noncanonical wrapper does not replay");
var observed = DateTimeOffset.UtcNow;
Check(RelayTargetProof.Verify(valid, TargetHash(target), RelayTargetProof.PublicKeySha256(client), observed) == receipt,
    "approved detached signature covers exact body");
Check(RelayTargetProof.Verify(valid, TargetHash(target), RelayTargetProof.PublicKeySha256(target), observed) is null,
    "a relay identity cannot use the target key");
Check(RelayTargetProof.Verify(valid, TargetHash(target), RelayTargetProof.PublicKeySha256(client), observed.AddHours(1))
    is null, "expired signer certificate refused");
Check(RelayTargetProof.Verify(Sign(receipt, client), TargetHash(client), RelayTargetProof.PublicKeySha256(otherClient), observed) is null,
    "client TLS certificate cannot authorize a target application receipt");
Check(RelayTargetProof.Verify(Sign(receipt, target, detach: false), TargetHash(target), RelayTargetProof.PublicKeySha256(client),
    observed) is null, "attached CMS refused");
Check(RelayTargetProof.Verify(Sign(receipt, target, additionalSigner: attacker), TargetHash(target),
    RelayTargetProof.PublicKeySha256(client), observed) is null, "multiple signers refused");
Check(RelayTargetProof.Verify(Sign(receipt with { ObservedAtUtc = WireJson.Utc(observed.AddHours(2)) }, target),
    TargetHash(target), RelayTargetProof.PublicKeySha256(client), observed) is null, "future observation refused");
var changedBody = valid with { BodyBase64 = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(
    receipt with { Outcome = "APPLICATION_REJECTED" }, WireJson.Options)) };
Expect(await Forward(site, changedBody), 422);
Expect(await Submit(site, receipt, attacker), 422);
Expect(await Submit(site, receipt with { HandoffId = Guid.NewGuid() }, target), 404);
Expect(await Submit(site, receipt with { RepresentationSha256 = new string('0', 64) }, target), 404);
Expect(await Submit(site, receipt with { GrantEpoch = "6" }, target), 404);
Expect(await Forward(foreign, valid), 404);
Check(await Count(site) == 0 && await Count(foreign) == 0, "rejected observations did not create an application row");

var concurrent = await Task.WhenAll(Forward(site, valid), Forward(site, valid));
Check(concurrent.Select(Status).Order().SequenceEqual([200, 201]), "concurrent exact replay returns one committed receipt");
var stored = Accept(concurrent[0]);
Check(stored == Accept(concurrent[1]) && stored.ApplicationReceiptId == receipt.ApplicationReceiptId &&
    stored.State == "APPLICATION_RECEIPT_RECORDED" && stored.AuthenticatedEvidenceSha256 == WireJson.Sha256(exact),
    "cloud acceptance retains immutable target proof identity");
Check(await Count(site) == 1, "application receipt is unique per scoped event");
Expect(await Submit(site, receipt with { Outcome = "APPLICATION_REJECTED" }, target), 409);
Expect(await Submit(site, receipt with { ApplicationReceiptId = Guid.NewGuid() }, target), 409);

Expect(await store.HandoffAsync(foreign.Certificate, foreign.Route, foreign.Event,
    new("2.0", foreign.Handoff, foreign.Result, 1, foreign.Digest, "1"), ct), 201);
await Task.Delay(10, ct);
var rejected = Draft(foreign) with { Outcome = "APPLICATION_REJECTED", ExternalCommitRef = "synthetic-refusal" };
Expect(await Submit(foreign, rejected, target), 201);
await using (var outcome = Bind("""
    SELECT outcome FROM dc.relay_application_receipt WHERE tenant_id=@tenant AND route_id=@route
    """, [("tenant", foreign.Tenant), ("route", foreign.Route)]))
{
    Check(await outcome.ExecuteScalarAsync(ct) is "APPLICATION_REJECTED", "authenticated rejection stays rejected");
}

await Execute("""
    UPDATE dc.relay_target_signer SET revoked_at=clock_timestamp()
    WHERE tenant_id=@tenant AND facility_id=@facility AND route_id=@route
    """, ("tenant", site.Tenant), ("facility", site.Facility), ("route", site.Route));
Expect(await Forward(site, valid), 422);
Check(await Count(site) == 1, "revocation retains the prior immutable decision");
Console.WriteLine("PASS independent relay target signature, scoped durable handoff, immutable receipt concurrency and revoked signer denial.");

Task<IResult> Forward(Site scope, RelayTargetReceiptSubmissionV2 submission) =>
    store.ApplicationReceiptAsync(scope.Certificate, scope.RelayPublicKey, scope.Route, scope.Event, submission, ct);
Task<IResult> Submit(Site scope, RelayTargetReceiptV2 evidence, X509Certificate2 signer) => Forward(scope, Sign(evidence, signer));

async Task<long> Count(Site scope)
{
    await using var query = Bind("SELECT count(*) FROM dc.relay_application_receipt WHERE tenant_id=@tenant AND facility_id=@facility",
        [("tenant", scope.Tenant), ("facility", scope.Facility)]);
    return (long)(await query.ExecuteScalarAsync(ct))!;
}

async Task<Site> Seed(X509Certificate2 relay, X509Certificate2 signer)
{
    var ids = Enumerable.Range(0, 17).Select(_ => Guid.NewGuid()).ToArray();
    var representation = JsonSerializer.SerializeToUtf8Bytes(new
        { schemaVersion = "2.0", resultId = ids[5], revision = 1, recordType = "SYNTHETIC_CAPTURE" }, WireJson.Options);
    var scope = new Site(ids[0], ids[1], ids[2], ids[3], ids[4], ids[5], ids[6], ids[7], TargetHash(relay),
        RelayTargetProof.PublicKeySha256(relay), WireJson.Sha256(representation));
    await Execute(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "seed-site.sql"), ct),
        ("tenant", scope.Tenant), ("facility", scope.Facility), ("relay", scope.Relay), ("route", scope.Route),
        ("destination", scope.Destination), ("result", scope.Result), ("event", scope.Event), ("fingerprint", scope.Certificate),
        ("body", representation), ("body_digest", scope.Digest), ("target_cert", TargetHash(signer)),
        ("target", ids[8]), ("actor", ids[9]), ("gateway", ids[10]), ("assignment", ids[11]), ("device", ids[12]),
        ("context", ids[13]), ("issuance", ids[14]), ("session", ids[15]), ("raw", ids[16]),
        ("parse_attempt", Guid.NewGuid()), ("raw_receipt", Guid.NewGuid()), ("evaluation", Guid.NewGuid()),
        ("policy", Guid.NewGuid()), ("gateway_cert", WireJson.Sha256(ids[10].ToByteArray())),
        ("profile", new string('1', 64)), ("manifest", new string('2', 64)), ("package", new string('3', 64)),
        ("correlation", new string('4', 64)), ("grant", new string('5', 64)), ("candidate", new string('6', 64)),
        ("raw_digest", WireJson.Sha256([0xaa])));
    return scope;
}

async Task Execute(string sql, params (string, object)[] parameters)
{
    await using var query = Bind(sql, parameters);
    await query.ExecuteNonQueryAsync(ct);
}

NpgsqlCommand Bind(string text, (string Name, object Value)[] parameters)
{
    var query = new NpgsqlCommand(text, admin);
    foreach (var (name, value) in parameters)
        query.Parameters.AddWithValue(name, value);
    return query;
}

static RelayTargetReceiptV2 Draft(Site site) => new("2.0", site.Tenant, site.Facility, site.Relay, site.Route, site.Destination,
    "7", site.Handoff, site.Event, site.Result, 1, site.Digest, Guid.NewGuid(),
    RelayTargetReceiptV2.ExpectedIdempotencyKey(site.Tenant, site.Facility, site.Route, site.Destination, site.Event),
    Guid.NewGuid(), "APPLICATION_CONFIRMED", "synthetic-receiving-commit", WireJson.Utc(DateTimeOffset.UtcNow));

static RelayTargetReceiptSubmissionV2 Sign(RelayTargetReceiptV2 receipt, X509Certificate2 signer, bool detach = true,
    X509Certificate2? additionalSigner = null)
{
    var body = JsonSerializer.SerializeToUtf8Bytes(receipt, WireJson.Options);
    var cms = new SignedCms(new ContentInfo(body), detach);
    cms.ComputeSignature(Signer(signer));
    if (additionalSigner is not null)
        cms.ComputeSignature(Signer(additionalSigner));
    return new(Convert.ToBase64String(body), Convert.ToBase64String(cms.Encode()));

    static CmsSigner Signer(X509Certificate2 cert) => new(SubjectIdentifierType.IssuerAndSerialNumber, cert)
    {
        IncludeOption = X509IncludeOption.EndCertOnly,
        DigestAlgorithm = new("2.16.840.1.101.3.4.2.1")
    };
}

static X509Certificate2 Certificate(bool clientPurpose = false)
{
    using var key = RSA.Create(2048);
    var request = new CertificateRequest("CN=DeviceConnect Synthetic Receipt Fixture", key,
        HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    if (clientPurpose)
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.2") }, true));
    return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(5));
}

static string TargetHash(X509Certificate2 value) => WireJson.Sha256(value.RawData);
static int Status(IResult reply) => ((IStatusCodeHttpResult)reply).StatusCode ?? 0;
static RelayTargetReceiptAcceptanceV2 Accept(IResult reply) =>
    (RelayTargetReceiptAcceptanceV2)((IValueHttpResult)reply).Value!;
static void Expect(IResult reply, int status) => Check(Status(reply) == status, $"expected HTTP {status}, got {Status(reply)}");
static void Check(bool condition, string label)
{
    if (!condition)
        throw new InvalidOperationException("FAIL " + label);
}

internal sealed record Site(Guid Tenant, Guid Facility, Guid Relay, Guid Route, Guid Destination, Guid Result, Guid Event,
    Guid Handoff, string Certificate, string RelayPublicKey, string Digest);
