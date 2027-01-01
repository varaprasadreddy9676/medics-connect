using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Ownership;
using Npgsql;

if (args.Length != 1)
    throw new ArgumentException("Supply the built standalone recovery API assembly path.");
var scratch = Directory.CreateTempSubdirectory("dc-recovery-");
using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
var ct = deadline.Token;

try
{
    await using var identity = new IdentityFixture(scratch);
    await identity.StartAsync();
    using var recipient = RSA.Create(2048);
    using var quarantine = RSA.Create(2048);
    string recipientFile = Path.Combine(scratch.FullName, "recipient.pem");
    string quarantineFile = Path.Combine(scratch.FullName, "quarantine.pem");
    await File.WriteAllTextAsync(recipientFile, recipient.ExportPkcs8PrivateKeyPem(), ct);
    await File.WriteAllTextAsync(quarantineFile, quarantine.ExportSubjectPublicKeyInfoPem(), ct);
    if (!OperatingSystem.IsWindows())
        File.SetUnixFileMode(recipientFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);

    var now = DateTimeOffset.UtcNow;
    using var grantSigner = Signer("original", now);
    using var exporter = Signer("recovery exporter", now);
    var scope = new OwnershipScope(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
        new string('a', 64), new string('b', 64));
    var grant = new OwnershipGrant("2.0", Guid.NewGuid(), scope, Guid.NewGuid(), 1, new string('c', 64), 1,
        now.AddMinutes(-10), now.AddMinutes(30), 60, AcquisitionCapability.PassiveReceive,
        OfflineDurableAcknowledgements: false, SyntheticOnly: true);
    var original = Sign(grant, grantSigner);
    var lane = new HistoricalLane(scope.TenantId, scope.FacilityId, scope.GatewayId, grant.AssignmentId, scope.DeviceId,
        grant.Generation, grant.ProfileLockSha256, WireJson.Sha256(original.Content));
    var fixture = new RecoveryFixture(scope, lane, original, grantSigner, exporter, now,
        PortableHistoricalArchive.KeyFingerprint(recipient));
    var adminDsn = Environment.GetEnvironmentVariable("DC_TEST_PG_ADMIN")
        ?? throw new InvalidOperationException("A disposable PostgreSQL owner DSN is required.");
    await using var admin = new NpgsqlConnection(adminDsn);
    await admin.OpenAsync(ct);
    await fixture.InitializeAsync(admin, identity.Issuer, ct);
    var dsn = new NpgsqlConnectionStringBuilder(adminDsn) { Username = "dc_test_recovery" }.ConnectionString;

    var start = new ProcessStartInfo
    {
        FileName = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet",
        UseShellExecute = false,
        RedirectStandardOutput = true
    };
    start.ArgumentList.Add(args[0]);
    foreach (var setting in new Dictionary<string, string>
    {
        ["DC_RECOVERY_DATABASE"] = dsn,
        ["DC_RECOVERY_OIDC_AUTHORITY"] = identity.Issuer,
        ["DC_RECOVERY_OIDC_AUDIENCE"] = IdentityFixture.Audience,
        ["DC_RECOVERY_OIDC_CA"] = identity.RootPath,
        ["DC_RECOVERY_BIND_ADDRESS"] = "127.0.0.1",
        ["DC_RECOVERY_PORT"] = "0",
        ["DC_RECOVERY_PFX"] = identity.PfxPath,
        ["DC_RECOVERY_PFX_PASSWORD"] = identity.PfxPassword,
        ["DC_RECOVERY_RECIPIENT_KEY_ID"] = fixture.RecipientKeyId,
        ["DC_RECOVERY_RECIPIENT_PRIVATE_PEM"] = recipientFile,
        ["DC_RECOVERY_QUARANTINE_KEY_ID"] = "synthetic-quarantine",
        ["DC_RECOVERY_QUARANTINE_PUBLIC_PEM"] = quarantineFile
    })
        start.Environment[setting.Key] = setting.Value;

    using var process = Process.Start(start)!;
    try
    {
        Uri address = await Ready(process, ct);
        _ = process.StandardOutput.ReadToEndAsync(ct);
        using var client = identity.Client(address);
        var requester = identity.Token(fixture.Requester, "operators", "recovery:request recovery:read");
        var reviewer = identity.Token(fixture.Reviewer, "operators", "recovery:approve recovery:read");
        var sameActor = identity.Token(fixture.ReviewerAliasOfRequester, "operators", "recovery:approve");
        var outside = identity.Token(fixture.ForeignReviewer, "operators", "recovery:approve recovery:read");
        var importer = identity.Token(fixture.Importer, "import-client", "recovery:import recovery:read");
        var wrongClient = identity.Token(fixture.Importer, "other-client", "recovery:import");
        var wrongAudience = identity.Token(fixture.Importer, "import-client", "recovery:import", "other-audience");
        string root = "/api/v2/recovery/cases";
        string path = root + "/" + fixture.Plan.CaseId;
        const string version = "2.0";

        await Expect(client, HttpMethod.Get, path, null, HttpStatusCode.Unauthorized, ct);
        var create = new { schemaVersion = version, caseId = fixture.Plan.CaseId, originId = fixture.Origin,
            firstSequence = 1, lastSequence = 6, importerId = fixture.Importer, recipientKeyId = fixture.RecipientKeyId,
            isolationEvidenceSha256 = fixture.Plan.IsolationEvidenceSha256, expiresAtUtc = fixture.Plan.ExpiresAtUtc,
            reason = fixture.Plan.Reason };
        await Expect(client, HttpMethod.Post, root, requester, HttpStatusCode.Created, ct, create);
        await Expect(client, HttpMethod.Post, root, requester, HttpStatusCode.OK, ct, create);
        await Expect(client, HttpMethod.Get, path, outside, HttpStatusCode.NotFound, ct);

        var fresh = fixture.Raw(Guid.NewGuid(), 2, "16.00");
        var archive = PortableHistoricalArchive.Create(fixture.Plan, fixture.ApprovalId, Guid.NewGuid(),
            [fixture.PriorRecord, fresh], recipient, exporter, now);
        await Expect(client, HttpMethod.Post, path + "/import", importer, HttpStatusCode.Conflict, ct, archive);
        var approval = new { schemaVersion = version, expectedVersion = 1, approvalId = fixture.ApprovalId };
        await Expect(client, HttpMethod.Post, path + "/approve", sameActor, HttpStatusCode.Forbidden, ct, approval);
        await Expect(client, HttpMethod.Post, path + "/approve", outside, HttpStatusCode.NotFound, ct, approval);
        await Expect(client, HttpMethod.Post, path + "/approve", reviewer, HttpStatusCode.OK, ct, approval);

        await Expect(client, HttpMethod.Post, path + "/import", wrongAudience, HttpStatusCode.Unauthorized, ct, archive);
        await Expect(client, HttpMethod.Post, path + "/import", wrongClient, HttpStatusCode.Forbidden, ct, archive);
        var corrupted = archive with { Ciphertext = (archive.Ciphertext[0] == 'a' ? 'b' : 'a') + archive.Ciphertext[1..] };
        await Expect(client, HttpMethod.Post, path + "/import", importer, HttpStatusCode.UnprocessableEntity, ct, corrupted);
        var initial = await Expect(client, HttpMethod.Post, path + "/import", importer, HttpStatusCode.Created, ct, archive);
        var replay = await Expect(client, HttpMethod.Post, path + "/import", importer, HttpStatusCode.OK, ct, archive);
        Assert(initial.GetRawText() == replay.GetRawText(), "Idempotent historical receipt body changed.");
        var receipts = initial.GetProperty("receipts");
        Assert(receipts.GetArrayLength() == 2 &&
            receipts[0].GetProperty("status").GetString() == "RECONCILED_EXISTING" &&
            receipts[0].GetProperty("priorReceiptId").GetGuid() == fixture.PriorReceipt &&
            receipts[1].GetProperty("status").GetString() == "QUARANTINED", "Historical decisions differ.");

        var bad = PortableHistoricalArchive.Create(fixture.Plan, fixture.ApprovalId, Guid.NewGuid(),
            [fixture.Raw(Guid.NewGuid(), 3, "17.0"), fixture.Raw(Guid.NewGuid(), 2, "17.1")], recipient, exporter, now);
        await Expect(client, HttpMethod.Post, path + "/import", importer, HttpStatusCode.Conflict, ct, bad);
        await fixture.VerifyIsolationAsync(admin, ct);

        var detail = await Expect(client, HttpMethod.Get, path, requester, HttpStatusCode.OK, ct);
        Assert(detail.GetProperty("unresolvedSequenceSlots").GetInt64() == 4, "Missing evidence was not reported.");
        var paged = await Expect(client, HttpMethod.Get, path + "/receipts?limit=1", importer, HttpStatusCode.OK, ct);
        Assert(paged.GetProperty("nextAfterSequence").GetInt64() == 1, "Historical cursor is invalid.");
        await Expect(client, HttpMethod.Post, path + "/revoke", reviewer, HttpStatusCode.OK, ct,
            new { schemaVersion = version, expectedVersion = 2 });
        await Expect(client, HttpMethod.Post, path + "/import", importer, HttpStatusCode.Conflict, ct, archive);
        Console.WriteLine("PASS scoped HTTPS recovery approvals, immutable old receipt reconciliation, quarantined import, conflict rollback and revocation.");
    }
    finally
    {
        if (!process.HasExited)
            process.Kill(entireProcessTree: true);
        await process.WaitForExitAsync();
    }
}
finally
{
    scratch.Delete(recursive: true);
}

static X509Certificate2 Signer(string name, DateTimeOffset now)
{
    using var rsa = RSA.Create(2048);
    var request = new CertificateRequest("CN=synthetic " + name, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    return request.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(2));
}

static SignedOwnershipDocument Sign(OwnershipGrant grant, X509Certificate2 signer)
{
    var content = JsonSerializer.SerializeToUtf8Bytes(grant, WireJson.Options);
    var cms = new SignedCms(new ContentInfo(content), detached: true);
    cms.ComputeSignature(new CmsSigner(signer) { DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"),
        IncludeOption = X509IncludeOption.EndCertOnly }, silent: true);
    return new(content, cms.Encode());
}

static async Task<Uri> Ready(Process process, CancellationToken ct)
{
    while (await process.StandardOutput.ReadLineAsync(ct) is { } line)
    {
        const string marker = "Now listening on: ";
        var location = line.IndexOf(marker, StringComparison.Ordinal);
        if (location >= 0)
        {
            var endpoint = new Uri(line[(location + marker.Length)..]);
            return new Uri($"https://localhost:{endpoint.Port}");
        }
    }
    throw new InvalidOperationException("Synthetic recovery API failed to start.");
}

static async Task<JsonElement> Expect(HttpClient client, HttpMethod method, string path, AuthenticationHeaderValue? token,
    HttpStatusCode status, CancellationToken ct, object? body = null)
{
    using var request = new HttpRequestMessage(method, path);
    request.Headers.Authorization = token;
    if (body is not null)
        request.Content = JsonContent.Create(body, options: WireJson.Options);
    using var reply = await client.SendAsync(request, ct);
    Assert(reply.StatusCode == status, $"Expected {(int)status} and received {(int)reply.StatusCode} for {path.Split('?')[0]}.");
    if (reply.Content.Headers.ContentType?.MediaType is not ("application/json" or "application/problem+json"))
        return default;
    using var json = JsonDocument.Parse(await reply.Content.ReadAsByteArrayAsync(ct));
    return json.RootElement.Clone();
}

static void Assert(bool condition, string message)
{
    if (!condition)
        throw new InvalidOperationException(message);
}
