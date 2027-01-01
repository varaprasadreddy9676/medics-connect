using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DeviceConnect.Cloud.EnrollmentApi;
using DeviceConnect.Contracts;
using Npgsql;

if (args is not ["--synthetic"])
    throw new InvalidOperationException("Use the isolated synthetic enrollment launcher.");

await using var admin = LocalDataSource("DC_ENROLLMENT_TEST_ADMIN");
await using var runtime = LocalDataSource("DC_ENROLLMENT_TEST_RUNTIME");
using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
var ct = timeout.Token;
var tenant = Guid.NewGuid();
var site = Guid.NewGuid();
var gateway = Guid.NewGuid();
var actor = new EnrollmentActor("https://identity.synthetic.invalid/realms/enrollment", "synthetic-provisioner");
await using var db = await admin.OpenConnectionAsync(ct);
foreach (var migration in new[] { "001_ingress.sql", "011_enrollment.sql", "016_enrollment_scope.sql" })
{
    await using var apply = new NpgsqlCommand(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, migration), ct), db);
    await apply.ExecuteNonQueryAsync(ct);
}
await using (var seed = new NpgsqlCommand("""
    INSERT INTO dc.facility VALUES (@tenant, @site);
    INSERT INTO dc.enrollment_provisioner (issuer,subject_id,tenant_id,facility_id,can_issue,can_revoke)
        VALUES (@issuer,@subject,@tenant,@site,true,true)
    """, db))
{
    seed.Parameters.AddWithValue("tenant", tenant);
    seed.Parameters.AddWithValue("site", site);
    seed.Parameters.AddWithValue("issuer", actor.Issuer);
    seed.Parameters.AddWithValue("subject", actor.Subject);
    await seed.ExecuteNonQueryAsync(ct);
}

using var caKey = RSA.Create(3072);
var caRequest = new CertificateRequest("CN=Isolated enrollment synthetic CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(60));
var enrollment = new EnrollmentStore(runtime, new EnrollmentIssuer(ca));

var enrollmentRequest = new IssueEnrollmentV2("2.0", tenant.ToString("D"), site.ToString("D"), gateway.ToString("D"), "ENROLL", null);
Check(await enrollment.IssueAsync(actor with { Subject = "other-subject" }, enrollmentRequest, ct) is null, "ungranted operator");
Check(await enrollment.IssueAsync(actor, enrollmentRequest with { FacilityId = Guid.NewGuid().ToString("D") }, ct) is null,
    "wrong facility");
var expired = await enrollment.IssueAsync(actor, enrollmentRequest, ct) ?? throw new InvalidOperationException("Grant missing.");
await using (var age = new NpgsqlCommand("UPDATE dc.enrollment_grant SET expires_at=clock_timestamp()-interval '1 second' WHERE grant_id=@id", db))
{
    age.Parameters.AddWithValue("id", Guid.Parse(expired.GrantId));
    await age.ExecuteNonQueryAsync(ct);
}
using (var expiredKey = RSA.Create(3072))
    Check((await enrollment.RedeemAsync(SignRequest(expired, expiredKey), null, ct)).Certificate is null, "expired code");

var grant = await enrollment.IssueAsync(actor, enrollmentRequest, ct) ?? throw new InvalidOperationException("Grant missing.");
using var initialKey = RSA.Create(3072);
using var alien = RSA.Create(3072);
var request = SignRequest(grant, initialKey);
var incorrect = SignRequest(grant, initialKey, alien);
Check((await enrollment.RedeemAsync(incorrect, null, ct)).Certificate is null, "wrong proof key");
foreach (var malformed in new[] { new string('a', 43), "?" + grant.Code[1..], "é" + grant.Code[1..], grant.Code + "=" })
    Check((await enrollment.RedeemAsync(request with { Code = malformed }, null, ct)).Certificate is null, "malformed one-use code");
Check((await enrollment.RedeemAsync(request with { CsrDerBase64 = "????" }, null, ct)).Certificate is null, "malformed CSR encoding");
Check((await enrollment.RedeemAsync(request with { ProofBase64 = "????" }, null, ct)).Certificate is null, "malformed proof encoding");
var scope = new EnrollmentScopeV2(enrollmentRequest.TenantId, enrollmentRequest.FacilityId, enrollmentRequest.GatewayId);
var different = Guid.NewGuid().ToString("D");
var wrongScopes = new[] { scope with { TenantId = different }, scope with { FacilityId = different }, scope with { GatewayId = different } };
foreach (var wrongScope in wrongScopes)
    Check(await enrollment.RedeemScopedAsync(Scoped(request, wrongScope), null, ct) is { Certificate: null, Conflict: false },
        "wrong expected binding refuses without consuming the grant");

var contenders = await Task.WhenAll(enrollment.RedeemAsync(request, null, ct),
    enrollment.RedeemScopedAsync(Scoped(request, scope), null, ct));
var original = contenders[0].Certificate ?? throw new InvalidOperationException("Initial enrollment did not issue.");
Check(contenders[1].Certificate == original, "concurrent exact requests return one stored certificate");
var changed = SignRequest(grant, alien);
Check((await enrollment.RedeemAsync(changed, null, ct)).Conflict, "changed request cannot reuse a grant");
Check((await enrollment.RedeemScopedAsync(Scoped(changed, scope), null, ct)).Conflict,
    "same-scope changed request preserves replay conflict");
foreach (var wrongScope in wrongScopes)
{
    Check(await enrollment.RedeemScopedAsync(Scoped(request, wrongScope), null, ct) is { Certificate: null, Conflict: false },
        "prior response is unavailable under a different binding");
    Check(await enrollment.RedeemScopedAsync(Scoped(changed, wrongScope), null, ct) is { Certificate: null, Conflict: false },
        "prior replay conflict does not identify a grant under a different binding");
}
using var first = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(original.CertificateDerBase64));
Check(first.Subject.Contains(gateway.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
    !first.Subject.Contains("Ignored input", StringComparison.OrdinalIgnoreCase), "issuer sets exact gateway identity");
Check(!first.Extensions.OfType<X509BasicConstraintsExtension>().Any(ext => ext.CertificateAuthority), "request cannot issue a CA");
Check(EnrollmentIssuer.ValidatePrior(first, ca, null), "issued certificate has valid mTLS chain and client capability");
Check(await Resolved(original.CertificateSha256), "enrolled certificate resolves to scoped gateway");

var renewal = enrollmentRequest with { Mode = "RENEW", PriorCertificateSha256 = original.CertificateSha256 };
var renewGrant = await enrollment.IssueAsync(actor, renewal, ct) ?? throw new InvalidOperationException("Renewal grant missing.");
using var renewedKey = RSA.Create(3072);
var renewalBody = SignRequest(renewGrant, renewedKey);
Check((await enrollment.RedeemAsync(renewalBody, null, ct)).Certificate is null, "renewal requires old mTLS");
Check(await enrollment.RedeemScopedAsync(Scoped(renewalBody, scope), null, ct) is { Certificate: null, Conflict: false },
    "scoped renewal also requires old mTLS");
Check((await enrollment.RedeemAsync(SignRequest(renewGrant, initialKey), first, ct)).Certificate is null, "renewal needs a different key");
Check(await enrollment.RedeemScopedAsync(Scoped(renewalBody, wrongScopes[2]), first, ct) is { Certificate: null, Conflict: false },
    "renewal also requires the exact expected gateway");
var updated = (await enrollment.RedeemScopedAsync(Scoped(renewalBody, scope), first, ct)).Certificate ??
    throw new InvalidOperationException("Renewal did not issue.");
Check(updated.PriorOverlapUntilUtc is { } overlap && WireJson.IsUtc(overlap), "bounded overlap recorded");
Check(await Resolved(original.CertificateSha256) && await Resolved(updated.CertificateSha256), "new and overlap resolve");
Check(await enrollment.IssueAsync(actor, renewal, ct) is null, "overlap key cannot renew");
Check(await enrollment.RevokeAsync(actor, new("2.0", tenant.ToString("D"), site.ToString("D"),
    gateway.ToString("D"), original.CertificateSha256), ct), "authorized revocation");
Check(!await Resolved(original.CertificateSha256) && await Resolved(updated.CertificateSha256),
    "revocation immediately excludes only the exact old certificate");

await using (var connection = await runtime.OpenConnectionAsync(ct))
await using (var forbidden = new NpgsqlCommand("SELECT code_digest FROM dc.enrollment_grant", connection))
{
    try
    {
        await forbidden.ExecuteScalarAsync(ct);
        throw new InvalidOperationException("Runtime could read the private grant table.");
    }
    catch (PostgresException e) when (e.SqlState == PostgresErrorCodes.InsufficientPrivilege)
    {
    }
}
Console.WriteLine("PASS synthetic enrollment scope, CSR proof, atomic replay, rotation, revocation and restricted storage.");

async Task<bool> Resolved(string fingerprint)
{
    await using var query = new NpgsqlCommand("SELECT gateway_id FROM dc.resolve_gateway(@fingerprint)", db);
    query.Parameters.AddWithValue("fingerprint", fingerprint);
    return await query.ExecuteScalarAsync(ct) is Guid found && found == gateway;
}

static RedeemEnrollmentV2 SignRequest(EnrollmentGrantV2 grant, RSA csrKey, RSA? proofKey = null)
{
    var cert = new CertificateRequest("CN=Ignored input", csrKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    cert.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    var csr = cert.CreateSigningRequest();
    var proof = (proofKey ?? csrKey).SignData(EnrollmentV2.ProofMessage(Guid.Parse(grant.GrantId), grant.Nonce, csr),
        HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    return new("2.0", grant.GrantId, grant.Code, Convert.ToBase64String(csr), Convert.ToBase64String(proof));
}

static RedeemScopedEnrollmentV2 Scoped(RedeemEnrollmentV2 request, EnrollmentScopeV2 scope) =>
    new(request.SchemaVersion, request.GrantId, request.Code, request.CsrDerBase64, request.ProofBase64, scope);

static NpgsqlDataSource LocalDataSource(string key)
{
    var config = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable(key)
        ?? throw new InvalidOperationException("Missing disposable enrollment database."));
    if (config.Host?.StartsWith("/tmp/dc-enrollment-pg.", StringComparison.Ordinal) != true ||
        config.Host.Contains(',') || config.Database != "postgres")
        throw new InvalidOperationException("Enrollment tests require the disposable socket-only fixture.");
    return NpgsqlDataSource.Create(config.ConnectionString);
}

static void Check(bool ok, string scenario)
{
    if (!ok)
        throw new InvalidOperationException("Enrollment assertion failed: " + scenario);
}
