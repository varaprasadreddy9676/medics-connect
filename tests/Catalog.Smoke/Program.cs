using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Plugin.Runner;
using Microsoft.AspNetCore.Http;
using Npgsql;

if (args is not ["--synthetic"])
    return 2;

using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(90));
var ct = deadline.Token;
await using var admin = PrivateDb("DC_CATALOG_TEST_ADMIN");
await using var runtime = PrivateDb("DC_CATALOG_TEST_RUNTIME");
foreach (var file in Directory.GetFiles(AppContext.BaseDirectory, "*.sql").Order(StringComparer.Ordinal))
    await AdminAsync(await File.ReadAllTextAsync(file, ct));

var now = DateTimeOffset.UtcNow;
using var rootKey = RSA.Create(2048);
var rootRequest = new CertificateRequest("CN=Catalog Synthetic Root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
using var root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(3));
using var signerKey = RSA.Create(2048);
var leafRequest = new CertificateRequest("CN=Catalog Synthetic Publisher", signerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], true));
using var issued = leafRequest.Create(root, now.AddMinutes(-5), now.AddDays(1), RandomNumberGenerator.GetBytes(16));
using var signer = issued.CopyWithPrivateKey(signerKey);
const string Publisher = "catalog-fixture";
const string Issuer = "https://fixture.invalid/realms/catalog";
var trust = new PublisherTrust(Publisher, root, WireJson.Sha256(signer.RawData), now.AddHours(1), new HashSet<string>());

var tenant = Guid.NewGuid();
var site = Guid.NewGuid();
var otherSite = Guid.NewGuid();
var otherTenant = Guid.NewGuid();
var foreignSite = Guid.NewGuid();
var submitter = Guid.NewGuid();
var reviewer = Guid.NewGuid();
var gateway = Guid.NewGuid();
var fingerprint = WireJson.Sha256("synthetic gateway certificate fixture"u8);
await AdminAsync("""
    INSERT INTO dc.facility VALUES (@tenant,@site),(@tenant,@otherSite),(@otherTenant,@foreignSite);
    INSERT INTO dc.control_principal(issuer,subject,tenant_id,facility_id,actor_id,actor_kind,allowed_scopes)
        VALUES (@issuer,'submitter',@tenant,@site,@uploader,'HUMAN',ARRAY['catalog:submit','catalog:approve']),
            (@issuer,'reviewer',@tenant,@site,@reviewer,'HUMAN',ARRAY['catalog:read','catalog:approve']),
            (@issuer,'other-site',@tenant,@otherSite,@reviewer,'HUMAN',ARRAY['catalog:read']),
            (@issuer,'foreign-tenant',@otherTenant,@foreignSite,@reviewer,'HUMAN',ARRAY['catalog:read']);
    INSERT INTO dc.gateway_identity(tenant_id,facility_id,gateway_id,fingerprint)
        VALUES (@tenant,@site,@gateway,@fingerprint);
    INSERT INTO dc.catalog_publisher(tenant_id,facility_id,publisher_id,uploader_actor,signer_digest,issuer_der,valid_until,snapshot_until)
        VALUES (@tenant,@site,@publisher,@uploader,@signer,@cert,@valid,@snapshot);
    """, ("tenant", tenant), ("site", site), ("otherSite", otherSite), ("otherTenant", otherTenant), ("foreignSite", foreignSite),
    ("issuer", Issuer), ("uploader", submitter), ("reviewer", reviewer), ("publisher", Publisher),
    ("signer", trust.SignerCertificateSha256), ("cert", root.RawData), ("valid", now.AddDays(1)), ("snapshot", now.AddHours(1)),
    ("gateway", gateway), ("fingerprint", fingerprint));

var scratch = Directory.CreateTempSubdirectory("dc-catalog-fixtures-");
try
{
    var publish = scratch.CreateSubdirectory("build");
    var reports = scratch.CreateSubdirectory("evidence");
    await File.WriteAllBytesAsync(Path.Combine(publish.FullName, "DeviceConnect.Plugin.SampleParser"),
        "Catalog smoke package synthetic fixture. This is never launched."u8.ToArray(), ct);
    foreach (var name in new[] { "tests", "scan", "sbom" })
        await File.WriteAllBytesAsync(Path.Combine(reports.FullName, name + ".json"), "{\"fixture\":\"synthetic\"}"u8.ToArray(), ct);
    var path = Path.Combine(scratch.FullName, "bundle.zip");
    var manifest = PackageBuilder.Build(publish.FullName, reports.FullName, "1.0.0", "linux-arm64",
        Publisher, "MIT", signer, path);
    var archive = await File.ReadAllBytesAsync(path, ct);
    var descriptor = new CatalogDescriptorV3("3.0", "dc.parser.sim-line", "1.0.0", Publisher,
        "linux-arm64", WireJson.Sha256(archive), manifest, "Fixture Model", "Reference Manufacturer", "Line", []);
    var raw = JsonSerializer.SerializeToUtf8Bytes(descriptor, WireJson.Options);
    var signature = Sign(raw, signer);
    Require(CatalogValidation.Valid(descriptor), "descriptor refused");
    var pkg = CatalogValidation.Verify(descriptor, raw, signature, path, trust, now);
    Refused(() => CatalogValidation.Verify(descriptor, raw, Sign(raw, signer)[..^1], path, trust, now));
    var wrongPlatform = descriptor with { Platform = "linux-x64" };
    var wrongRaw = JsonSerializer.SerializeToUtf8Bytes(wrongPlatform, WireJson.Options);
    Refused(() => CatalogValidation.Verify(wrongPlatform, wrongRaw, Sign(wrongRaw, signer), path, trust, now));
    Refused(() => CatalogValidation.Verify(descriptor, raw, signature, path,
        trust with { RevocationSnapshotExpiresAt = now.AddSeconds(-1) }, now));

    var store = new CatalogStore(runtime);
    var uploader = Context("submitter", "catalog:submit catalog:approve");
    var approver = Context("reviewer", "catalog:read catalog:approve");
    async Task<int> Upload(ValidatedCatalogPackage package) => Status(await store.ScopedAsync(uploader, "catalog:submit",
        (tx, actor, token) => CatalogStore.InsertAsync(tx, actor, package, raw, signature, archive, token), ct));
    Require(await Upload(pkg) == 201 && await Upload(pkg) == 200, "archive approval or stable replay failed");
    Require(await Upload(pkg with { Metadata = pkg.Metadata with { ArchiveSha256 = new string('b', 64) } }) == 409,
        "same version accepted different digest");
    var id = (descriptor.PackageId, descriptor.Version, descriptor.Platform);
    var scan = new CatalogDecisionV3("3.0", Guid.NewGuid().ToString(), 1, "SCANNED", pkg.Metadata.ScanSha256);
    async Task<int> Review(HttpContext caller, CatalogDecisionV3 decision) =>
        Status(await store.ScopedAsync(caller, "catalog:approve",
            (tx, actor, token) => CatalogStore.DecideAsync(tx, actor, id, decision, token), ct));
    Require(await Review(uploader, scan) == 403, "submitter approved own package");
    Require(await Review(approver, scan with { EvidenceSha256 = new string('c', 64) }) == 409, "unbound scan evidence accepted");
    Require(await Review(approver, scan) == 204 && await Review(approver, scan) == 204, "scan replay changed result");
    Require(await Review(approver, scan with { State = "QUARANTINED" }) == 409, "changed event ID was reused");
    Require(await Review(approver, new("3.0", Guid.NewGuid().ToString(), 2, "TESTED", pkg.Metadata.TestSha256)) == 204,
        "independent test report was refused");
    Require(await Review(approver, new("3.0", Guid.NewGuid().ToString(), 3, "APPROVED", pkg.Metadata.ManifestSha256)) == 204,
        "independent approval was refused");
    Require(await Review(approver, new("3.0", Guid.NewGuid().ToString(), 4, "PUBLISHED", pkg.Metadata.ManifestSha256)) == 204,
        "approved package could not publish");

    async Task<int> Visible(HttpContext caller) => Status(await store.ScopedAsync(caller, "catalog:read", async (tx, _, token) =>
        await CatalogStore.FindAsync(tx, id, true, token) is null ? Results.NotFound() : Results.Ok(), ct));
    Require(await Visible(approver) == 200 && await Visible(Context("other-site", "catalog:read")) == 404 &&
        await Visible(Context("foreign-tenant", "catalog:read")) == 404, "catalog metadata crossed facility or tenant scope");
    var unauthorized = Context("foreign-tenant", "catalog:read");
    unauthorized.Request.QueryString = new QueryString("?facilityId=" + site.ToString("D"));
    Require(await Visible(unauthorized) == 403, "facility selector changed tenant authority");

    Task<IResult> Download(NpgsqlTransaction tx, CancellationToken token) => Task.FromResult(Results.Ok());
    Require(Status(await store.GatewayScopedAsync(fingerprint, pkg.Metadata.ArchiveSha256, Download, ct)) == 404,
        "ungranted gateway could fetch archive");
    await AdminAsync("""
        INSERT INTO dc.catalog_gateway_download(tenant_id,facility_id,gateway_id,archive_digest,expires_at)
            VALUES (@tenant,@site,@gateway,@digest,@expires)
        """, ("tenant", tenant), ("site", site), ("gateway", gateway), ("digest", pkg.Metadata.ArchiveSha256),
        ("expires", now.AddMinutes(10)));
    Require(Status(await store.GatewayScopedAsync(fingerprint, pkg.Metadata.ArchiveSha256, Download, ct)) == 200,
        "exact gateway grant was refused");
    await AdminAsync("UPDATE dc.catalog_publisher SET revoked_digests = ARRAY[@root]", ("root", WireJson.Sha256(root.RawData)));
    Require(await Visible(approver) == 404, "newly revoked root did not hold prior publication");
    Console.WriteLine("PASS catalog signed archive, exact platform, independent review and replay, tenant/facility RLS, gateway grant and root revocation.");
}
finally
{
    scratch.Delete(recursive: true);
}

return 0;

async Task AdminAsync(string sql, params (string Name, object Value)[] parameters)
{
    await using var command = admin.CreateCommand(sql);
    foreach (var (name, value) in parameters)
        command.Parameters.AddWithValue(name, value);
    await command.ExecuteNonQueryAsync(ct);
}

static NpgsqlDataSource PrivateDb(string name)
{
    var config = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable(name));
    if (config.Host?.StartsWith("/tmp/dc-catalog-pg.", StringComparison.Ordinal) != true || config.Database != "postgres")
        throw new InvalidOperationException("Catalog smoke requires a disposable local PostgreSQL cluster.");
    return NpgsqlDataSource.Create(config.ConnectionString);
}

static DefaultHttpContext Context(string subject, string scopes) => new()
{
    User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("iss", Issuer), new Claim("sub", subject), new Claim("scope", scopes)], "fixture")),
};

static int Status(IResult result) => (result as IStatusCodeHttpResult)?.StatusCode ?? 200;

static void Require(bool condition, string failure)
{
    if (!condition)
        throw new InvalidOperationException(failure);
}

static byte[] Sign(byte[] content, X509Certificate2 signer)
{
    var cms = new SignedCms(new ContentInfo(content), detached: true);
    cms.ComputeSignature(new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, signer)
    {
        DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"), IncludeOption = X509IncludeOption.EndCertOnly,
    });
    return cms.Encode();
}

static void Refused(Action action)
{
    try
    {
        action();
    }
    catch (Exception error) when (error is CryptographicException or InvalidDataException)
    {
        return;
    }
    throw new InvalidOperationException("An invalid signed package was accepted.");
}
