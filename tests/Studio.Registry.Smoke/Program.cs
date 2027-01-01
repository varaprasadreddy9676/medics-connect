using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Studio;
using Npgsql;

using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
var ct = timeout.Token;
var adminConnection = Environment.GetEnvironmentVariable("DC_TEST_PG_ADMIN")
    ?? throw new InvalidOperationException("A disposable PostgreSQL database is required.");
await using var admin = new NpgsqlConnection(adminConnection);
await admin.OpenAsync(ct);
await Command("""
    CREATE ROLE dc_ingress NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_control NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_worker NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_artifact_worker NOLOGIN NOBYPASSRLS;
    CREATE ROLE studio_fixture_control LOGIN NOBYPASSRLS;
    GRANT dc_control TO studio_fixture_control
    """);
foreach (var name in new[] { "001_ingress.sql", "002_parse.sql", "003_review.sql", "005_issuance.sql", "006_artifacts.sql",
    "007_ownership.sql", "009_capture_commands.sql", "010_v2_parsing.sql", "018_studio_registry.sql", "021_studio_handoff_actor.sql" })
    await Command(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, name), ct));

var tenant = Guid.NewGuid();
var facility = Guid.NewGuid();
var foreign = Guid.NewGuid();
var foreignFacility = Guid.NewGuid();
var siblingFacility = Guid.NewGuid();
const string issuer = "https://synthetic.example.invalid/studio";
var profile = new string('1', 64);
var approved = new StudioReferenceParserV1("dc.parser.sim-capture", "2.0.0", new string('2', 64), new string('3', 64), "2.0.0");
await Command("""
    INSERT INTO dc.facility (tenant_id,facility_id) VALUES (@tenant,@facility),(@foreign,@foreign_facility),(@tenant,@sibling_facility);
    INSERT INTO dc.profile_lock (tenant_id,facility_id,profile_lock,plugin_id,package_version,manifest_sha256,
        parser_package_sha256,mapping_version,context_issuer)
    VALUES (@tenant,@facility,@profile,'dc.parser.sim-capture','2.0.0',@manifest,@archive,'2.0.0','urn:dc:demo:order');
    INSERT INTO dc.capture_parse_profile (tenant_id,facility_id,profile_lock,plugin_id,package_version,parser_manifest_sha256,
        parser_package_sha256,mapping_version,context_issuer)
    VALUES (@tenant,@facility,@profile,'dc.parser.sim-capture','2.0.0',@manifest,@archive,'2.0.0','urn:dc:demo:order')
    """, ("tenant", tenant), ("facility", facility), ("foreign", foreign), ("foreign_facility", foreignFacility), ("sibling_facility", siblingFacility),
    ("profile", profile), ("manifest", approved.ManifestSha256), ("archive", approved.ArchiveSha256));

var author = await Actor("author", tenant, facility, "studio:draft", "studio:review", "studio:preview");
var reviewer = await Actor("reviewer", tenant, facility, "studio:review", "studio:publish");
var publisher = await Actor("publisher", tenant, facility, "studio:publish", "studio:deploy");
var deployer = await Actor("deployer", tenant, facility, "studio:deploy");
var outsider = await Actor("outsider", foreign, foreignFacility, "studio:preview", "studio:review");
var sibling = await Actor("sibling", tenant, siblingFacility, "studio:preview", "studio:review");

await using var data = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(adminConnection) { Username = "studio_fixture_control" }.ConnectionString);
var store = new ReviewStore(data);
var original = Draft();
var approval = new StudioFixtureApproval(original.Fixtures.Select(fixture => fixture.EvidenceSha256));
var entered = await Create(author, original, "draft-1");
Expect(entered, 201);
var version = Value(entered).GetProperty("versionId").GetGuid();
var proof = Proof(entered);
var exactReplay = await Create(author, original, "draft-1");
Expect(exactReplay, 200);
Check(Value(exactReplay).GetProperty("versionId").GetGuid() == version, "draft replay retained version ID");
Expect(await Create(author, original with { Draft = original.Draft with { ProfileId = "dc.profile.changed" } }, "draft-1"),
    409, "IDEMPOTENCY_CONFLICT");
Expect(await store.ScopedAsync(outsider, "studio:preview", "HUMAN",
    (tx, p) => ReviewStore.ReadStudioVersionReplyAsync(tx, p, version, ct), ct), 404, "STUDIO_VERSION_UNAVAILABLE");

var self = new StudioReviewRequest("1.0", proof, true, "SYNTHETIC_FIXTURES_CONFIRMED");
Expect(await store.ScopedAsync(sibling, "studio:preview", "HUMAN",
    (tx, p) => ReviewStore.ReadStudioVersionReplyAsync(tx, p, version, ct), ct), 404, "STUDIO_VERSION_UNAVAILABLE");
Expect(await Review(sibling, version, self, "cross-facility-review"), 404, "STUDIO_VERSION_UNAVAILABLE");
Expect(await Review(outsider, version, self, "cross-tenant-review"), 404, "STUDIO_VERSION_UNAVAILABLE");
Expect(await Review(author, version, self, "author-review"), 403, "STUDIO_SELF_REVIEW_FORBIDDEN");
Expect(await Review(reviewer, version, self with { Proof = proof with { FixtureSetSha256 = new string('0', 64) } }, "wrong-fixture"),
    409, "STUDIO_REVIEW_CONFLICT");
var mismatch = await Create(author, original with
{
    Fixtures = [original.Fixtures[0] with { ExpectedObservations = [] }]
}, "draft-difference");
Expect(mismatch, 201);
var mismatchVersion = Value(mismatch).GetProperty("versionId").GetGuid();
Expect(await Review(reviewer, mismatchVersion, self with { Proof = Proof(mismatch) }, "mismatch-review"),
    409, "STUDIO_APPROVED_FIXTURE_PROOF_REQUIRED");
Expect(await Review(reviewer, mismatchVersion, self with
{
    Proof = Proof(mismatch), Approve = false, ReasonCode = "FIXTURE_OUTPUT_DIFFERS"
}, "mismatch-reject"), 201);

var foreignSample = "UNSTRUCTURED-SAMPLE\n"u8.ToArray();
var unsupported = original with
{
    Fixtures = [original.Fixtures[0] with { EvidenceBase64 = Convert.ToBase64String(foreignSample),
        EvidenceSha256 = WireJson.Sha256(foreignSample), ExpectedDisposition = "INVALID_REFERENCE_FRAME", ExpectedObservations = [] }]
};
Expect(await Create(author, unsupported, "unsupported-evidence"), 422, "STUDIO_SYNTHETIC_FIXTURE_REQUIRED");

var commandId = Guid.NewGuid();
var injected = new[]
{
    new ReferenceCaptureFrameV2(ReferenceCaptureFrameV2.OnDemand, ReferenceCaptureFrameV2.SourceIdForCommand(commandId), commandId,
        Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1, new string('4', 64), "FINAL", "15.0", "16.00").Encode(),
    new ReferenceCaptureFrameV2(ReferenceCaptureFrameV2.Unsolicited, "STUDIO-CALLER-ASSERTION", null,
        Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1, new string('4', 64), "FINAL", "15.0", "16.00").Encode()
};
foreach (var (bytes, index) in injected.Select((value, index) => (value, index)))
{
    var unapproved = original with
    {
        Fixtures = [original.Fixtures[0] with
        {
            EvidenceBase64 = Convert.ToBase64String(bytes), EvidenceSha256 = WireJson.Sha256(bytes)
        }]
    };
    Expect(await store.ScopedAsync(author, "studio:preview", "HUMAN",
        (tx, p) => ReviewStore.PreviewStudioAsync(tx, p, unapproved, approval, ct), ct), 422, "STUDIO_SYNTHETIC_FIXTURE_REQUIRED");
    Expect(await Create(author, unapproved, $"unapproved-fixture-{index}"), 422, "STUDIO_SYNTHETIC_FIXTURE_REQUIRED");
}

var forgedDigest = original with
{
    Fixtures = [original.Fixtures[0] with { EvidenceBase64 = Convert.ToBase64String(injected[0]) }]
};
Expect(await Create(author, forgedDigest, "forged-approved-digest"), 422, "STUDIO_SYNTHETIC_FIXTURE_REQUIRED");
Expect(await store.ScopedAsync(author, "studio:preview", "HUMAN",
    (tx, p) => ReviewStore.PreviewStudioAsync(tx, p, original, new StudioFixtureApproval([]), ct), ct),
    422, "STUDIO_SYNTHETIC_FIXTURE_REQUIRED");


var acceptedReview = await Review(reviewer, version, self, "review-1");
Expect(acceptedReview, 201);
var reviewId = Value(acceptedReview).GetProperty("reviewId").GetGuid();
var acceptedReplay = await Review(reviewer, version, self, "review-1");
Expect(acceptedReplay, 200);
Check(Value(acceptedReplay).GetProperty("reviewId").GetGuid() == reviewId, "review replay retained decision ID");
Expect(await Review(reviewer, version, self with { Approve = false }, "review-1"), 409, "IDEMPOTENCY_CONFLICT");

var publish = new StudioPublishRequest("1.0", reviewId, proof);
Expect(await Publish(reviewer, publish, "self-publish", null), 403, "STUDIO_PUBLICATION_ACTOR_FORBIDDEN");
Expect(await Publish(publisher, publish with { Proof = proof with { PreviewSha256 = new string('0', 64) } },
    "changed-preview", null), 409, "STUDIO_APPROVAL_CONFLICT");
Expect(await Publish(publisher, publish, "publish-1", null), 503, "STUDIO_SIGNER_UNAVAILABLE");

var files = Directory.CreateTempSubdirectory("dc-studio-sign-");
try
{
    using var key = RSA.Create(2048);
    var request = new CertificateRequest("CN=DeviceConnect Synthetic Studio", key, HashAlgorithmName.SHA256,
        RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));
    var certFile = Path.Combine(files.FullName, "publication.pem");
    var keyFile = Path.Combine(files.FullName, "publication-key.pem");
    await File.WriteAllTextAsync(certFile, cert.ExportCertificatePem(), ct);
    await File.WriteAllTextAsync(keyFile, key.ExportPkcs8PrivateKeyPem(), ct);
    using var signer = new StudioPublicationSigner(certFile, keyFile);
    Expect(await Publish(publisher, publish, "publish-1", signer), 503, "STUDIO_SIGNER_UNAVAILABLE");

    await Command("""
        INSERT INTO dc.studio_signer_grant (tenant_id,facility_id,signer_sha256,starts_at,expires_at)
        VALUES (@tenant,@facility,@sha,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour')
        """, ("tenant", tenant), ("facility", facility), ("sha", signer.Fingerprint));
    var issued = await Publish(publisher, publish, "publish-1", signer);
    Expect(issued, 201);
    var publication = Value(issued);
    Verify(publication, "exactDraftLockBase64", "lockSignatureBase64", proof.DraftSha256, signer.Fingerprint);
    var manifestHash = publication.GetProperty("manifestSha256").GetString()!;
    var manifest = Verify(publication, "exactManifestBase64", "manifestSignatureBase64", manifestHash, signer.Fingerprint);
    using var signed = JsonDocument.Parse(manifest);
    Check(signed.RootElement.GetProperty("proof").Deserialize<StudioProofIdentity>(WireJson.Options) == proof &&
        signed.RootElement.GetProperty("reviewId").GetGuid() == reviewId, "signed proof binds reviewed fixture and preview hashes");
    var publicationId = publication.GetProperty("publicationId").GetGuid();
    var publishedReplay = await Publish(publisher, publish, "publish-1", signer);
    Expect(publishedReplay, 200);
    Check(Value(publishedReplay).GetProperty("manifestSignatureBase64").GetString() ==
        publication.GetProperty("manifestSignatureBase64").GetString(), "publication replay retained exact detached signature");

    var deployment = new StudioDeploymentRequest("1.0", publicationId, manifestHash, proof.DraftSha256);
    Expect(await Deploy(author, deployment, "no-deploy-scope", signer), 403, "SCOPE_FORBIDDEN");
    Expect(await Deploy(publisher, deployment, "own-deployment", signer), 403, "STUDIO_DEPLOYMENT_ACTOR_FORBIDDEN");
    Expect(await Deploy(deployer, deployment with { ManifestSha256 = new string('0', 64) }, "other-proof", signer),
        409, "STUDIO_DEPLOYMENT_PROOF_CONFLICT");
    foreach (var previousActor in new[] { author, reviewer, publisher })
    {
        await using var scopedConnection = await data.OpenConnectionAsync(ct);
        await using var narrowTransaction = await scopedConnection.BeginTransactionAsync(ct);
        await using var direct = new NpgsqlCommand("""
            SELECT set_config('dc.tenant_id',@tenant::text,true),set_config('dc.facility_id',@facility::text,true);
            INSERT INTO dc.studio_deployment_handoff (tenant_id,facility_id,version_id,handoff_id,publication_id,
                manifest_sha256,requested_by,created_at,expires_at)
            SELECT p.tenant_id,p.facility_id,p.version_id,gen_random_uuid(),p.publication_id,p.manifest_sha256,
                CASE @actor WHEN 'author' THEN p.authored_by WHEN 'reviewer' THEN p.reviewed_by ELSE p.published_by END,
                instant,instant+interval '1 minute'
            FROM dc.studio_profile_publication p CROSS JOIN (SELECT clock_timestamp() AS instant) t
            WHERE p.version_id=@version;
            """, scopedConnection, narrowTransaction);
        direct.Parameters.AddWithValue("tenant", tenant);
        direct.Parameters.AddWithValue("facility", facility);
        direct.Parameters.AddWithValue("version", version);
        direct.Parameters.AddWithValue("actor", previousActor.Subject);
        try
        {
            await direct.ExecuteNonQueryAsync(ct);
            throw new InvalidOperationException("The database allowed an involved Studio actor to authorize handoff.");
        }
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.CheckViolation &&
            ex.ConstraintName == "studio_handoff_independent_actor")
        {
        }
    }
    var handoff = await Deploy(deployer, deployment, "deploy-1", signer);
    Expect(handoff, 201);
    var handoffReplay = await Deploy(deployer, deployment, "deploy-1", signer);
    Expect(handoffReplay, 200);
    Check(Value(handoffReplay).GetProperty("handoffId").GetGuid() == Value(handoff).GetProperty("handoffId").GetGuid() &&
        Value(handoffReplay).GetProperty("expiresAtUtc").GetString() == Value(handoff).GetProperty("expiresAtUtc").GetString(),
        "replay does not extend deployment handoff");

    await Command("UPDATE dc.studio_signer_grant SET revoked_at=clock_timestamp() WHERE tenant_id=@tenant AND facility_id=@facility",
        ("tenant", tenant), ("facility", facility));
    Expect(await Deploy(deployer, deployment, "deploy-1", signer), 503, "STUDIO_SIGNER_UNAVAILABLE");
    await Command("""
        UPDATE dc.capture_parse_profile SET parser_package_sha256=@changed
        WHERE tenant_id=@tenant AND facility_id=@facility
        """, ("tenant", tenant), ("facility", facility), ("changed", new string('9', 64)));
    Expect(await Deploy(deployer, deployment, "deploy-after-package-drift", signer), 409, "STUDIO_APPROVED_FIXTURE_PROOF_REQUIRED");
    Expect(await store.ScopedAsync(author, "studio:preview", "HUMAN",
        (tx, p) => ReviewStore.ReadStudioVersionReplyAsync(tx, p, version, ct), ct), 200);
}
finally
{
    files.Delete(recursive: true);
}
Console.WriteLine("PASS scoped draft, exact fixture review, independent signed publication, protected handoff and replay.");

Task<Reply> Create(TokenActor actor, ReferenceStudioRequest body, string key) =>
    store.ScopedAsync(actor, "studio:draft", "HUMAN", (tx, p) => ReviewStore.CreateStudioVersionAsync(tx, p, body, key, approval, ct), ct);
Task<Reply> Review(TokenActor actor, Guid id, StudioReviewRequest body, string key) =>
    store.ScopedAsync(actor, "studio:review", "HUMAN", (tx, p) => ReviewStore.ReviewStudioVersionAsync(tx, p, id, body, key, approval, ct), ct);
Task<Reply> Publish(TokenActor actor, StudioPublishRequest body, string key, StudioPublicationSigner? signer) =>
    store.ScopedAsync(actor, "studio:publish", "HUMAN",
        (tx, p) => ReviewStore.PublishStudioVersionAsync(tx, p, version, body, key, signer, approval, ct), ct);
Task<Reply> Deploy(TokenActor actor, StudioDeploymentRequest body, string key, StudioPublicationSigner? signer) =>
    store.ScopedAsync(actor, "studio:deploy", "HUMAN",
        (tx, p) => ReviewStore.AuthorizeStudioHandoffAsync(tx, p, version, body, key, signer, approval, ct), ct);

ReferenceStudioRequest Draft()
{
    var sent = new ReferenceCaptureFrameV2("UNSOLICITED", "STUDIO-FIXTURE-1", null, Guid.NewGuid(), Guid.NewGuid(),
        Guid.NewGuid(), 1, new string('4', 64), "FINAL", "15.0", "16.00").Encode();
    return new("1.0", profile, new("1.0", "dc.profile.studio-smoke", "SIMULATOR_ONLY", "TCP_LOOPBACK",
            approved, [new("R", 1), new("L", 2)]),
        [new(Guid.NewGuid().ToString("D"), Convert.ToBase64String(sent), WireJson.Sha256(sent), "REFERENCE_PARSED",
            [new(1, "reference.right", "R", "RIGHT", "15.0", "15.0", 1, null),
             new(2, "reference.left", "L", "LEFT", "16.00", "16.00", 2, null)])]);
}

async Task<TokenActor> Actor(string subject, Guid tenantId, Guid facilityId, params string[] scopes)
{
    await Command("""
        INSERT INTO dc.control_principal (issuer,subject,tenant_id,facility_id,actor_id,actor_kind,allowed_scopes)
        VALUES (@issuer,@subject,@tenant,@facility,@actor,'HUMAN',@scopes)
        """, ("issuer", issuer), ("subject", subject), ("tenant", tenantId), ("facility", facilityId),
        ("actor", Guid.NewGuid()), ("scopes", scopes));
    return new(issuer, subject, scopes, facilityId);
}

async Task Command(string sql, params (string Name, object Value)[] values)
{
    await using var command = new NpgsqlCommand(sql, admin);
    foreach (var (name, value) in values)
        command.Parameters.AddWithValue(name, value);
    await command.ExecuteNonQueryAsync(ct);
}

static byte[] Verify(JsonElement reply, string bodyField, string signatureField, string digest, string signer)
{
    var body = reply.GetProperty(bodyField).GetBytesFromBase64();
    var cms = new SignedCms(new ContentInfo(body), detached: true);
    cms.Decode(reply.GetProperty(signatureField).GetBytesFromBase64());
    cms.CheckSignature(verifySignatureOnly: true);
    Check(cms.SignerInfos.Count == 1 && WireJson.Sha256(cms.SignerInfos[0].Certificate!.RawData) == signer &&
        WireJson.Sha256(body) == digest, "exact published bytes and configured signer match");
    return body;
}

static StudioProofIdentity Proof(Reply reply) => Value(reply).GetProperty("proof").Deserialize<StudioProofIdentity>(WireJson.Options)!;
static JsonElement Value(Reply reply) => reply.Payload ?? throw new InvalidOperationException("Expected response payload.");
static void Expect(Reply reply, int status, string? code = null) =>
    Check(reply.Status == status && (code is null || reply.Code == code), $"expected {status} {code}, got {reply.Status} {reply.Code}");
static void Check(bool ok, string label)
{
    if (!ok)
        throw new InvalidOperationException("FAIL " + label);
}
