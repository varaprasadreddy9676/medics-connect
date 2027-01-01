using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Capture;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.Ownership;

if (!OperatingSystem.IsLinux() || args.Length != 1)
    throw new InvalidOperationException("Run the capture reference probe on Linux with a synthetic simulator assembly.");
var publicationPath = PublicationPath();
var credentials = JsonSerializer.Deserialize<Credentials>(await Console.In.ReadLineAsync() ?? "", WireJson.Options)
    ?? throw new InvalidDataException("Disposable capture credentials were not supplied.");
using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(100));
var ct = deadline.Token;
var work = Directory.CreateTempSubdirectory("dc-capture-reference-");
try
{
    await RunAsync(credentials, args[0], work.FullName, publicationPath, ct);
    Console.WriteLine("Capture reference passed: scoped HTTPS issuance and mTLS, one exact acquisition and ACK, interrupted upload and lost-receipt recovery, parser DONE/AWAITING_POLICY.");
}
finally
{
    work.Delete(recursive: true);
}

static async Task RunAsync(Credentials credentials, string simulator, string work, string? publicationPath, CancellationToken ct)
{
    const string fixturePath = ".dev/capture";
    const string edge = fixturePath + "/edge";
    const string advancePath = "/api/v2/edge/capture/commands/";
    var origin = new Uri("https://localhost:8443/");
    var control = new Uri("https://localhost:8444/");
    var fixture = JsonSerializer.Deserialize<Fixture>(await File.ReadAllBytesAsync(fixturePath + "/fixture.json", ct), JsonSerializerOptions.Web)
        ?? throw new InvalidDataException("Missing disposable capture fixture.");
    var site = fixture.Site;
    var assignment = Assignment.Read(edge);
    Require(assignment.CloudOrigin == origin && assignment.TcpPort == fixture.Port && assignment.SyntheticOnly &&
        assignment.TenantId == site.TenantId && assignment.GatewayId == site.GatewayId &&
        assignment.AssignmentId == site.AssignmentId && assignment.DeviceId == site.DeviceId &&
        assignment.ProfileLockSha256 == fixture.ProfileLockSha256, "signed assignment matches the disposable fixture");
    var password = (await File.ReadAllTextAsync(".dev/pki/pfx-password", ct)).Trim();
    using var root = X509CertificateLoader.LoadCertificateFromFile(edge + "/cloud-root.cer");
    using var gateway = X509CertificateLoader.LoadPkcs12FromFile(edge + "/gateway-client.pfx", password, X509KeyStorageFlags.EphemeralKeySet);
    using var other = X509CertificateLoader.LoadPkcs12FromFile(".dev/edge/b/gateway-client.pfx", password, X509KeyStorageFlags.EphemeralKeySet);
    Require(gateway.HasPrivateKey && other.HasPrivateKey && WireJson.Sha256(gateway.RawData) == assignment.GatewayCertificateSha256 &&
        WireJson.Sha256(other.RawData) != assignment.GatewayCertificateSha256, "distinct gateway certificates");
    using var web = TrustedHttp(root);
    using var edgeHttp = TrustedHttp(root, gateway);
    using var otherHttp = TrustedHttp(root, other);
    var capture = new CaptureGatewayClient(edgeHttp, origin);
    var foreignCapture = new CaptureGatewayClient(otherHttp, origin);

    var issued = await ResolveContextAsync(web, control, site, credentials.Context, ct);

    var grant = new SignedOwnershipDocument(await File.ReadAllBytesAsync(edge + "/ownership-grant.json", ct),
        await File.ReadAllBytesAsync(edge + "/ownership-grant.p7s", ct));
    Require(WireJson.Sha256(grant.Content) == fixture.GrantSha256, "exact approved ownership grant");
    var physicalFingerprint = WireJson.Sha256(Encoding.ASCII.GetBytes(FormattableString.Invariant($"dc.synthetic.tcp.loopback.v1:{fixture.Port}")));
    var scope = new OwnershipScope(site.TenantId, site.FacilityId, site.GatewayId, site.DeviceId,
        physicalFingerprint, assignment.GatewayCertificateSha256);
    using var anchor = new AuthenticatedFileOwnershipAnchor(Path.Combine(work, "ownership.anchor"), site.GatewayId,
        RandomNumberGenerator.GetBytes(32));
    anchor.ProvisionNew();
    var locks = Directory.CreateDirectory(Path.Combine(work, "locks")).FullName;
    var controller = new OwnershipController(scope, locks, new OwnershipLedger(Path.Combine(work, "ownership.sqlite"), anchor),
        Authority(edge, "ownership-assignment-authority.cer", OwnershipAuthorityRole.Assignment),
        Authority(edge, "ownership-freshness-authority.cer", OwnershipAuthorityRole.Freshness), TimeProvider.System);
    using var device = await PhysicalDevice.StartAsync(simulator, fixture.Port, site.DeviceId, work, ct);
    var challengeId = controller.IssueOnlineChallenge();
    var freshness = await PostAsync(edgeHttp, new Uri(origin, "/api/v2/edge/ownership/freshness"),
        new { schemaVersion = "2.0", challengeId, fixture.GrantSha256 }, HttpStatusCode.OK, ct);
    var proof = freshness.Deserialize<SignedOwnershipDocument>(WireJson.Options) ?? throw new InvalidDataException("Missing cloud ownership proof.");
    LoopbackSession? transport = null;
    using var ownership = controller.Open(grant, proof, () => transport = new LoopbackSession(fixture.Port, physicalFingerprint, ct));
    var sessionId = ownership.PhysicalSessionId;
    Require(ownership.AssignmentId == site.AssignmentId && ownership.Generation == assignment.Generation, "active device lease");
    bool PermitActive() => ownership.Permit(AcquisitionOperation.ActiveCaptureCommand).Allowed;
    var session = new SyntheticCaptureSession(transport!.Stream, site.DeviceId, sessionId, TimeProvider.System);
    await session.VerifyPeerAsync(PermitActive, ct);
    var generation = assignment.Generation.ToString(CultureInfo.InvariantCulture);
    Require(await capture.RegisterAsync(new("2.0", site.AssignmentId.ToString("D"), generation,
        sessionId.ToString("D"), fixture.GrantSha256), ct), "mTLS session registration");

    var request = new RequestCaptureV2("2.0", site.AssignmentId.ToString("D"), generation, sessionId.ToString("D"),
        issued.ContextId.ToString("D"), issued.IssuanceId.ToString("D"), issued.ContextVersion,
        DateTimeOffset.UtcNow.AddMinutes(2).UtcDateTime.ToString(WireJson.UtcFormat, CultureInfo.InvariantCulture), CaptureV2.ReferenceAcquire);
    var requestUri = new Uri(control, $"/api/v2/capture-commands?facilityId={site.FacilityId:D}");
    var requestKey = Guid.NewGuid().ToString("D");
    JsonElement requested;
    var browserCapture = Environment.GetEnvironmentVariable("DC_TEST_HIS_CAPTURE_BROWSER") == "1";
    await using var browser = browserCapture ? await HisCaptureBrowser.RequestAsync(request, ct) : null;
    if (browser is not null)
    {
        var browserProof = browser.Evidence;
        Require((browserProof.Body with { RequestedDeadlineUtc = request.RequestedDeadlineUtc }) == request &&
            WireJson.IsId(browserProof.IdempotencyKey), "browser used the exact issued context and registered session");
        request = browserProof.Body;
        requestKey = browserProof.IdempotencyKey;
        requested = browserProof.Command;
    }
    else
        requested = await PostAsync(web, requestUri, request, HttpStatusCode.Created, ct, credentials.Human, requestKey);
    var replay = await PostAsync(web, requestUri, request, HttpStatusCode.OK, ct, credentials.Human, requestKey);
    Require(JsonElement.DeepEquals(requested, replay), "exact human request replay");
    await PostAsync(web, requestUri, request with { ContextVersion = 2 }, HttpStatusCode.Conflict, ct, credentials.Human, requestKey);
    var commandId = requested.GetProperty("commandId").GetGuid();
    Require(requested.GetProperty("version").GetInt32() == 1 && requested.GetProperty("state").GetString() == "REQUESTED",
        "human request initial state");
    Require((await foreignCapture.ReadQueueAsync(sessionId, ct)).Count == 0, "foreign gateway sees no matching commands");
    var delivery = (await capture.ReadQueueAsync(sessionId, ct)).Single();
    Require(delivery.CommandId == commandId && delivery.State == "REQUESTED" && delivery.Version == 1, "exact assigned queue entry");
    var command = Authority(edge, "capture-command-authority.cer", OwnershipAuthorityRole.CaptureCommand)
        .Verify<SignedCaptureV2>(new(delivery.Content, delivery.DetachedCms), OwnershipAuthorityRole.CaptureCommand, DateTimeOffset.UtcNow);
    Require(command.SchemaVersion == "2.0" && command.CommandId == commandId && command.TenantId == site.TenantId &&
        command.FacilityId == site.FacilityId && command.GatewayId == site.GatewayId && command.DeviceId == site.DeviceId &&
        command.AssignmentId == site.AssignmentId && command.Generation == generation && command.DeviceSessionId == sessionId &&
        command.ContextId == issued.ContextId && command.IssuanceId == issued.IssuanceId && command.ContextVersion == issued.ContextVersion &&
        command.CorrelationSha256 == issued.CorrelationSha256 && command.ProfileLockSha256 == assignment.ProfileLockSha256 &&
        command.Capability == CaptureV2.ReferenceAcquire, "verified CMS binds the command to the exact issued context and physical session");

    CaptureStatusV2 Status(Guid id, int version, string state, string reason) => new("2.0", sessionId.ToString("D"), id.ToString("D"), version, state, reason);
    var accept = Status(Guid.NewGuid(), 1, "ACCEPTED", "OWNERSHIP_VERIFIED");
    Require(await foreignCapture.ReportAsync(commandId, accept, ct) is null, "foreign gateway cannot accept command");
    Require(await capture.ReportAsync(commandId, accept, ct) is { Version: 2 }, "exact accept transition");
    Require(await capture.ReportAsync(commandId, Status(Guid.NewGuid(), 2, "ARMED", "DEVICE_ARMED"), ct) is { Version: 3 }, "exact arm transition");

    var journalPath = Path.Combine(work, "capture.sqlite");
    var journalKey = RandomNumberGenerator.GetBytes(32);
    using var journal = new SyntheticCaptureJournal(journalPath, assignment.Lane, journalKey);
    var ackChecks = 0;
    var acquired = await session.AcquireAsync(command, journal, PermitActive,
        () => ownership.Permit(AcquisitionOperation.Receive).Allowed,
        raw =>
        {
            Require(journal.ReadPending()?.Evidence.RawId == raw.ToString("D"), "durable exact raw identity precedes ACK");
            ackChecks++;
            return ownership.Permit(AcquisitionOperation.AcknowledgeDurableFrame,
                new(raw, site.AssignmentId, assignment.Generation, sessionId)).Allowed;
        },
        async (id, token) => (await capture.ReportAsync(commandId, Status(id, 3, "EXECUTING", "EXECUTION_RECORDED"), token))?.Version, ct);
    Require(acquired.State == CaptureExecutionDisposition.Durable && acquired.ExecutionVersion == 4 && ackChecks == 1,
        "one journaled and acknowledged execution");
    var pending = journal.ReadPending() ?? throw new InvalidDataException("No durable capture evidence.");
    var localReplay = await session.AcquireAsync(command, journal, PermitActive,
        () => ownership.Permit(AcquisitionOperation.Receive).Allowed,
        _ => throw new InvalidDataException("The local retry attempted to ACK twice."),
        (_, _) => throw new InvalidDataException("The local retry attempted to execute twice."), ct);
    Require(localReplay.State == CaptureExecutionDisposition.AlreadyDurable && localReplay.Pending == pending,
        "exact local retry reconciles without another physical execution");
    var execution = journal.ReadUnfinishedExecutions().Single();
    Require(execution.CommandId == commandId && execution.DeviceSessionId == sessionId && execution.CloudExecutionVersion == 4,
        "durable execution identity and cloud revision");
    var complete = Status(execution.CompletionEventId, 4, "COMPLETED", "FRAME_DURABLE");
    // The failed event is not replayed later. The success uses the journal's stable completion ID.
    Require(await capture.ReportAsync(commandId, complete with { EventId = Guid.NewGuid().ToString("D") }, ct) is null,
        "completion is refused before cloud durability");
    var evidenceUri = new Uri(origin, $"{advancePath}{commandId:D}/evidence");
    await PostAsync(otherHttp, evidenceUri, pending.Evidence, HttpStatusCode.Forbidden, ct);
    var receiptUri = new Uri(origin, $"/api/v2/edge/capture/evidence/{pending.Evidence.RawId}/receipt");
    var fault = new EvidenceUploadFault(evidenceUri, pending);
    using (var interruptedHttp = TrustedHttp(root, gateway, fault))
    {
        var interruptedCapture = new CaptureGatewayClient(interruptedHttp, origin);
        await ExpectInterruptionAsync(interruptedCapture, pending, "before-send", ct);
        using (var missing = await edgeHttp.GetAsync(receiptUri, ct))
            Require(missing.StatusCode == HttpStatusCode.NotFound, "a blocked upload created no cloud receipt");
        Require(journal.ReadPending() == pending, "an unavailable upload did not change local evidence");

        await ExpectInterruptionAsync(interruptedCapture, pending, "after-commit", ct);
        Require(journal.ReadPending() == pending && journal.GetStatus().PendingCount == 1,
            "a lost committed receipt left the original evidence pending");
    }
    var committedReceipt = fault.CommittedReceipt ??
        throw new InvalidDataException("The lost response did not carry a verified committed receipt.");
    journal.Dispose();
    using var reopened = ReopenJournal();
    Require(reopened.ReadPending() == pending && reopened.ReadUnfinishedExecutions().Single() == execution,
        "the reopened encrypted journal retained exact evidence and execution event identities");
    using var ownerLookup = await edgeHttp.GetAsync(receiptUri, ct);
    var receipt = await capture.SubmitAsync(reopened.ReadPending()!, ct) ??
        throw new InvalidDataException("No cloud evidence receipt after reopening the journal.");
    Require(receipt == committedReceipt && await capture.SubmitAsync(pending, ct) == receipt,
        "exact mTLS evidence replay returned the original committed receipt");

    SyntheticCaptureJournal ReopenJournal()
    {
        try
        {
            return new SyntheticCaptureJournal(journalPath, assignment.Lane, journalKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(journalKey);
        }
    }

    using var foreignLookup = await otherHttp.GetAsync(receiptUri, ct);
    Require(ownerLookup.StatusCode == HttpStatusCode.OK &&
        await ownerLookup.Content.ReadFromJsonAsync<CaptureEvidenceReceiptV2>(WireJson.Options, ct) == receipt &&
        foreignLookup.StatusCode == HttpStatusCode.NotFound, "receipt lookup preserves exact evidence and gateway scope");
    var (payload, frame) = pending.Evidence.Decode(commandId);
    var changed = (frame with { RightLexeme = frame.RightLexeme + "0" }).Encode();
    await PostAsync(edgeHttp, evidenceUri, pending.Evidence with
    {
        PayloadBase64 = Convert.ToBase64String(changed), PayloadSha256 = WireJson.Sha256(changed), ByteLength = changed.Length,
    }, HttpStatusCode.Conflict, ct);
    Require(reopened.RecordReceipt(receipt with { Sequence = "2" }) is false && reopened.ReadPending() == pending,
        "a receipt with the wrong sequence could not clear the reopened journal");
    Require(reopened.RecordReceipt(receipt) && reopened.ReadPending() is null && reopened.GetStatus().PendingCount == 0,
        "durable receipt reconciles the exact pending spool");
    var completed = await capture.ReportAsync(commandId, complete, ct);
    Require(completed is { Version: 5 } && await capture.ReportAsync(commandId, complete, ct) == completed &&
        reopened.RecordCompletion(commandId) && reopened.ReadUnfinishedExecutions().Count == 0,
        "completion reconciles with the original cloud event");
    Require((await capture.ReadQueueAsync(sessionId, ct)).Count == 0, "completed command is no longer in the queue");

    await device.VerifyAsync(commandId, sessionId, Guid.Parse(pending.Evidence.RawId), payload, ct);
    await DatabaseProof.VerifyAsync(site, command, pending.Evidence, receipt, frame, payload, ct);

    if (browser is not null)
    {
        await browser.VerifyUnavailableAsync(ct);
        var raw = Guid.Parse(pending.Evidence.RawId);
        await DatabaseProof.SeedManualPolicyAsync(site, command, ct);
        Uri ReviewUri(string action) => new(control, $"/api/v2/capture-review-items/{raw:D}/{action}?facilityId={site.FacilityId:D}");
        var evaluation = await PostAsync(web, ReviewUri("evaluate"), new { }, HttpStatusCode.Created, ct,
            credentials.Human, Guid.NewGuid().ToString("D"));
        var outcome = evaluation.GetProperty("outcome");
        Require(evaluation.GetProperty("rawId").GetGuid() == raw &&
            evaluation.GetProperty("receiptId").GetString() == receipt.ReceiptId &&
            outcome.GetProperty("disposition").GetString() == "REVIEW_REQUIRED", "explicit technical approval is required");
        var approved = await PostAsync(web, ReviewUri("decision"), new
        {
            evaluationId = outcome.GetProperty("evaluationId").GetGuid(), approve = true, reasonCode = "SYNTHETIC_SOURCE_VERIFIED",
        }, HttpStatusCode.Created, ct, credentials.Human, Guid.NewGuid().ToString("D"));
        var decision = approved.GetProperty("outcome");
        Require(decision.GetProperty("disposition").GetString() == "ELIGIBLE", "authenticated technical decision is eligible");
        var expected = await DatabaseProof.ReadApprovedResultAsync(site, command, pending.Evidence, receipt, frame,
            decision.GetProperty("evaluationId").GetGuid(), ct);
        var cancelled = browser.Evidence.CancelledCommandId;
        Require(cancelled != Guid.Empty && cancelled != commandId, "the browser proved a different cancelled command");
        var cancelledResultUri = new Uri(control, $"/api/v2/capture-commands/{cancelled:D}/result?facilityId={site.FacilityId:D}");
        using var cancelledLookup = new HttpRequestMessage(HttpMethod.Get, cancelledResultUri);
        cancelledLookup.Headers.Authorization = new AuthenticationHeaderValue("Bearer", credentials.Human);
        using var cancelledReply = await web.SendAsync(cancelledLookup, ct);
        var problem = await cancelledReply.Content.ReadFromJsonAsync<JsonElement>(WireJson.Options, ct);
        Require(cancelledReply.StatusCode == HttpStatusCode.NotFound && problem.GetProperty("code").GetString() == "NOT_FOUND",
            "a different cancelled command in the same scope cannot retrieve the approved result");
        HisCaptureBrowser.ArtifactPreview? preview = null;
        if (Environment.GetEnvironmentVariable("DC_HIS_CAPTURE_LINKED_ARTIFACT_FIXTURE") == "1")
        {
            Require(Environment.GetEnvironmentVariable("COMPOSE_PROJECT_NAME") == "device-connect-capture-smoke",
                "isolated linked capture artifact fixture");
            var source = pending.Evidence;
            var artifactSequence = checked(long.Parse(source.Sequence, CultureInfo.InvariantCulture) + 1);
            var artifact = new ArtifactInitV2("2.0", Guid.NewGuid().ToString("D"), source.GatewayId, source.AssignmentId,
                source.Generation, artifactSequence.ToString(CultureInfo.InvariantCulture), source.DeviceId, source.ProfileLockSha256,
                source.DeviceSessionId, WireJson.Utc(DateTimeOffset.UtcNow), "text/plain", payload.Length, WireJson.Sha256(payload), source.RawId);
            var artifactReceipt = await capture.UploadSinglePartArtifactAsync(artifact, payload, ct);
            var linked = await capture.LinkCompletedCaptureArtifactAsync(commandId, source, receipt, artifactReceipt, ct);
            Require(linked.Outcome == "LINKED", "the original synthetic capture has one independently receipted artifact link");
            await DatabaseProof.GrantLinkedArtifactViewerAsync(site, commandId, Guid.Parse(linked.ArtifactRawId), ct);
            preview = new(linked.ArtifactRawId, artifactReceipt.ArtifactSha256, new UTF8Encoding(false, true).GetString(payload));
        }
        await browser.VerifyResultAsync(expected.Projection, ct, preview);
        if (publicationPath is not null)
            await WritePublicationAsync(publicationPath, expected.Publication, ct);
        Console.WriteLine("Reference HIS result withheld until approval and exact published observations displayed in browser.");
    }
}

static async Task<ContextReply> ResolveContextAsync(HttpClient web, Uri control, Site site, string contextToken,
    CancellationToken ct)
{
    if (Environment.GetEnvironmentVariable("DC_HIS_CAPTURE_DIRECT_FIXTURE") == "1")
    {
        Require(Environment.GetEnvironmentVariable("COMPOSE_PROJECT_NAME") == "device-connect-capture-smoke" &&
            Environment.GetEnvironmentVariable("DC_TEST_HIS_CAPTURE_BROWSER") == "1", "isolated direct HIS browser fixture");
        await using var stream = File.OpenRead(".dev/capture/direct/fixture.json");
        Require(stream.Length is > 0 and <= 4096, "bounded direct HIS context manifest");
        var direct = await JsonSerializer.DeserializeAsync<DirectContextFixture>(stream, JsonSerializerOptions.Web, ct)
            ?? throw new InvalidDataException("Missing direct HIS context manifest.");
        Require(direct.SchemaVersion == "1.0" && direct.TenantId == site.TenantId && direct.FacilityId == site.FacilityId &&
            direct.ContextId != Guid.Empty && direct.IssuanceId != Guid.Empty && direct.ContextVersion == 1 &&
            direct.Issuer == "urn:dc:demo:order" && WireJson.IsDigest(direct.CorrelationSha256), "exact direct HIS context binding");
        return new ContextReply(direct.ContextId, direct.IssuanceId, direct.ContextVersion, direct.CorrelationSha256);
    }

    var issuanceId = Guid.NewGuid();
    var requestId = Guid.NewGuid().ToString("D");
    var contextResponse = await PostAsync(web, new Uri(control, $"/api/v2/contexts?facilityId={site.FacilityId:D}"), new
    {
        schemaVersion = "2.0", sourceVersion = "1", sourceEvidenceSha256 = WireJson.Sha256(issuanceId.ToByteArray()),
        issuer = "urn:dc:demo:order", identifierType = "ORDER", externalIdentifier = $"TEST-CAPTURE-{issuanceId:N}", issuanceId,
        subjectRef = (string?)null,
    }, HttpStatusCode.Created, ct, contextToken, requestId);
    var issued = contextResponse.Deserialize<ContextReply>(JsonSerializerOptions.Web) ?? throw new InvalidDataException("Missing context reply.");
    Require(issued.ContextId != Guid.Empty && issued.IssuanceId == issuanceId && issued.ContextVersion == 1 &&
        WireJson.IsDigest(issued.CorrelationSha256), "authorized external context issuance");

    return issued;
}

static string? PublicationPath()
{
    var path = Environment.GetEnvironmentVariable("DC_TEST_HIS_CAPTURE_PUBLICATION_FILE");
    if (path is null)
        return null;

    if (!OperatingSystem.IsLinux() || Environment.GetEnvironmentVariable("DC_TEST_HIS_CAPTURE_BROWSER") != "1" ||
        !Path.IsPathFullyQualified(path) || path != Path.GetFullPath(path) || Path.GetFileName(path).Length == 0)
        throw new InvalidOperationException("Publication requires a fresh absolute file in the disposable browser workspace.");

    var directory = Path.GetDirectoryName(path)!;
    var temporary = Path.GetFullPath(Path.GetTempPath());
    var relative = Path.GetRelativePath(temporary, directory);
    if (Path.IsPathRooted(relative) || relative is "." or ".." || relative.StartsWith("../", StringComparison.Ordinal) ||
        !Directory.Exists(directory) || File.Exists(path) || Directory.Exists(path))
        throw new InvalidOperationException("Publication requires a new file in an existing workspace under the temporary directory.");

    var ancestor = temporary;
    foreach (var segment in relative.Split(Path.DirectorySeparatorChar))
    {
        ancestor = Path.Combine(ancestor, segment);
        if ((File.GetAttributes(ancestor) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("The disposable publication workspace must not contain linked directories.");
    }

    const UnixFileMode nonOwner = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
    if ((File.GetUnixFileMode(directory) & nonOwner) != 0)
        throw new InvalidOperationException("The disposable publication workspace must be private to its owner.");
    return path;
}

static async Task WritePublicationAsync(string path, DatabaseProof.PublicationManifest manifest, CancellationToken ct)
{
    if (!OperatingSystem.IsLinux())
        throw new PlatformNotSupportedException();

    var stage = Path.Combine(Path.GetDirectoryName(path)!, $".publication-{Guid.NewGuid():N}.tmp");
    try
    {
        await using (var file = new FileStream(stage, new FileStreamOptions
        {
            Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
        }))
        {
            await JsonSerializer.SerializeAsync(file, manifest, WireJson.Options, ct);
        }
        ct.ThrowIfCancellationRequested();
        File.Move(stage, path, overwrite: false);
    }
    finally
    {
        File.Delete(stage);
    }
}

static async Task ExpectInterruptionAsync(CaptureGatewayClient capture, PendingCaptureEvidence pending, string stage,
    CancellationToken ct)
{
    try
    {
        await capture.SubmitAsync(pending, ct);
    }
    catch (SyntheticUploadInterrupted error) when (error.Stage == stage)
    {
        return;
    }

    throw new InvalidDataException("The expected synthetic upload interruption did not occur.");
}

static HttpClient TrustedHttp(X509Certificate2 root, X509Certificate2? client = null, DelegatingHandler? fault = null)
{
    var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck,
        DisableCertificateDownloads = true };
    policy.CustomTrustStore.Add(root);
    policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
    var ssl = new SslClientAuthenticationOptions { CertificateChainPolicy = policy };
    if (client is not null)
        ssl.ClientCertificates = new X509CertificateCollection { client };
    var transport = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, SslOptions = ssl };
    if (fault is not null)
        fault.InnerHandler = transport;
    return new HttpClient(fault is null ? transport : fault)
    {
        Timeout = TimeSpan.FromSeconds(7),
    };
}

static async Task<JsonElement> PostAsync<T>(HttpClient http, Uri route, T value, HttpStatusCode expected, CancellationToken ct,
    string? bearer = null, string? key = null)
{
    using var request = new HttpRequestMessage(HttpMethod.Post, route) { Content = JsonContent.Create(value, options: WireJson.Options) };
    if (bearer is not null)
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
    if (key is not null)
        request.Headers.Add("Idempotency-Key", key);
    using var response = await http.SendAsync(request, ct);
    Require(response.StatusCode == expected, $"{route.AbsolutePath} expected {(int)expected} received {(int)response.StatusCode}");
    return (int)expected < 400 ? await response.Content.ReadFromJsonAsync<JsonElement>(WireJson.Options, ct) : default;
}

static OwnershipAuthority Authority(string path, string name, OwnershipAuthorityRole role)
{
    using var cert = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(path, name));
    return new OwnershipAuthority(role, WireJson.Sha256(cert.RawData), cert.NotAfter.ToUniversalTime(), Revoked: false);
}

static void Require(bool passed, string check)
{
    if (!passed)
        throw new InvalidDataException("Capture reference check failed. " + check);
}

internal sealed record Credentials(string Human, string Context);
internal sealed record Fixture(Site Site, int Port, string ProfileLockSha256, string GrantSha256);
internal sealed record Site(Guid TenantId, Guid FacilityId, Guid GatewayId, Guid AssignmentId, Guid DeviceId);
internal sealed record ContextReply(Guid ContextId, Guid IssuanceId, int ContextVersion, string CorrelationSha256);

internal sealed record DirectContextFixture(string SchemaVersion, Guid TenantId, Guid FacilityId, Guid ContextId,
    Guid IssuanceId, int ContextVersion, string Issuer, string CorrelationSha256);
