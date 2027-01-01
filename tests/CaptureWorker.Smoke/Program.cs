using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using DeviceConnect.Cloud.CaptureWorker;
using DeviceConnect.Contracts;
using DeviceConnect.Infrastructure.Postgres;
using DeviceConnect.Plugin.CaptureSdk;
using Npgsql;

if (OperatingSystem.IsWindows())
    throw new PlatformNotSupportedException("Capture worker smoke requires PostgreSQL and an external Unix-socket parser.");
if (args.Length != 1)
    throw new ArgumentException("Supply the built standalone capture parser assembly.");
using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
var ct = deadline.Token;
var correctionPublication = Environment.GetEnvironmentVariable("DC_TEST_CAPTURE_CORRECTION_PUBLICATION") == "1";
var correctionAssertions = correctionPublication || Environment.GetEnvironmentVariable("DC_TEST_CAPTURE_CORRECTION_ASSERTIONS") == "1";
var directReconciliation = Environment.GetEnvironmentVariable("DC_TEST_DIRECT_RECONCILIATION") == "1";
var operatorCommands = Environment.GetEnvironmentVariable("DC_TEST_CAPTURE_OPERATOR_COMMANDS") == "1";
var postgres = Environment.GetEnvironmentVariable("DC_TEST_PG_ADMIN")
    ?? throw new InvalidOperationException("A disposable PostgreSQL fixture is required.");
await using var admin = new NpgsqlConnection(postgres);
await admin.OpenAsync(ct);
await Execute("""
    CREATE ROLE dc_ingress NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_control NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_worker NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_dispatcher NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_artifact_worker NOLOGIN NOBYPASSRLS;
    CREATE ROLE capture_fixture_ingress LOGIN NOBYPASSRLS;
    CREATE ROLE capture_fixture_worker LOGIN NOBYPASSRLS;
    CREATE ROLE capture_fixture_control LOGIN NOBYPASSRLS;
    GRANT dc_ingress TO capture_fixture_ingress;
    GRANT dc_control TO capture_fixture_control
    """);
foreach (var migration in new[] { "001_ingress.sql", "002_parse.sql", "003_review.sql", "005_issuance.sql",
    "006_artifacts.sql", "007_ownership.sql", "009_capture_commands.sql", "010_v2_parsing.sql",
    "012_capture_policy.sql", "014_canonical_capture.sql" })
    await Execute(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, migration), ct));
if (correctionAssertions)
{
    foreach (var migration in new[] { "015_relay_handoff.sql", "017_relay_application_receipt.sql",
        "019_relay_receipt_skew.sql", "020_relay_operator_status.sql", "022_capture_correction_assertion.sql" })
        await Execute(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, migration), ct));
    await Execute("CREATE ROLE capture_fixture_relay LOGIN NOBYPASSRLS IN ROLE dc_relay");
}
if (correctionPublication)
    foreach (var migration in new[] { "024_capture_direct_route.sql", "028_capture_correction_publication.sql",
        "029_capture_correction_route_lock.sql" })
        await Execute(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, migration), ct));
if (operatorCommands)
    await Execute(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "023_capture_operator_cancel.sql"), ct));
if (directReconciliation)
{
    if (correctionAssertions || operatorCommands)
        throw new InvalidOperationException("Run direct reconciliation as a separate disposable smoke.");
    foreach (var migration in new[] { "004_dispatch.sql", "015_relay_handoff.sql", "017_relay_application_receipt.sql",
        "024_capture_direct_route.sql",
        "025_capture_direct_delivery.sql", "026_capture_direct_receipt.sql", "030_direct_receipt_outcome.sql",
        "031_direct_his_reconciliation.sql" })
        await Execute(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, migration), ct));
    Environment.SetEnvironmentVariable("DC_CAPTURE_DIRECT_ENABLED", "1");
}
await Execute("GRANT dc_capture_worker TO capture_fixture_worker");

var expected = new CaptureWorkerScope(Guid.NewGuid(), Guid.NewGuid());
var assignment = Guid.NewGuid();
var device = Guid.NewGuid();
var gateway = Guid.NewGuid();
var session = Guid.NewGuid();
var context = Guid.NewGuid();
var issuance = Guid.NewGuid();
var actor = Guid.NewGuid();
const string issuer = "urn:dc:reference:capture";
var fingerprint = new string('1', 64);
var profile = new string('2', 64);
var manifest = new string('3', 64);
var archive = new string('4', 64);
var grant = new string('5', 64);
var correlation = new string('6', 64);
await Execute("""
    INSERT INTO dc.facility VALUES (@tenant,@facility);
    INSERT INTO dc.gateway_identity(tenant_id,facility_id,gateway_id,fingerprint) VALUES (@tenant,@facility,@gateway,@cert);
    INSERT INTO dc.assignment(tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,profile_lock,active)
    VALUES (@tenant,@facility,@assignment,1,@gateway,@device,@profile,true);
    INSERT INTO dc.profile_lock(tenant_id,facility_id,profile_lock,plugin_id,package_version,manifest_sha256,
        parser_package_sha256,mapping_version,context_issuer)
    VALUES (@tenant,@facility,@profile,'dc.parser.sim-capture','2.0.0',@manifest,@package,'2.0.0',@issuer);
    INSERT INTO dc.capture_parse_profile(tenant_id,facility_id,profile_lock,plugin_id,package_version,parser_manifest_sha256,
        parser_package_sha256,mapping_version,context_issuer)
    VALUES (@tenant,@facility,@profile,'dc.parser.sim-capture','2.0.0',@manifest,@package,'2.0.0',@issuer);
    INSERT INTO dc.worker_scope_grant VALUES ('capture_fixture_worker', @tenant, @facility);
    INSERT INTO dc.authorized_ownership_grant(tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,
        gateway_cert_sha256,profile_lock,grant_sha256,trust_epoch,active_from,active_until)
    VALUES (@tenant,@facility,@assignment,1,@gateway,@device,@cert,@profile,@grant,1,
        clock_timestamp() - interval '1 minute', clock_timestamp() + interval '30 minutes');
    INSERT INTO dc.capture_capability_grant(tenant_id,facility_id,profile_lock,device_id,capability)
    VALUES (@tenant,@facility,@profile,@device,'REFERENCE_RECEIVE'),
        (@tenant,@facility,@profile,@device,'REFERENCE_ACQUIRE')
    """, ("tenant", expected.TenantId), ("facility", expected.FacilityId), ("assignment", assignment), ("device", device),
    ("gateway", gateway), ("cert", fingerprint), ("profile", profile), ("manifest", manifest), ("package", archive),
    ("issuer", issuer), ("grant", grant));

await Execute("""
    BEGIN;
    INSERT INTO dc.context_issuance(tenant_id,facility_id,context_id,issuance_id,issuer,identifier_type,
        external_identifier,subject_issuer,subject_identifier,correlation_sha256,current_version,current_state)
    VALUES (@tenant,@facility,@context,@issuance,@issuer,'ORDER','TEST-CAPTURE-ISSUANCE',
        CASE WHEN @correction THEN 'urn:dc:synthetic:subject' END, CASE WHEN @correction THEN 'TEST-SUBJECT-1' END,
        @correlation,1,'ACTIVE');
    INSERT INTO dc.context_issuance_version(tenant_id,facility_id,context_id,version,source_version,state,source_evidence_sha256,reported_by)
    VALUES (@tenant,@facility,@context,1,1,'ACTIVE',@correlation,@actor);
    COMMIT
    """, ("tenant", expected.TenantId), ("facility", expected.FacilityId), ("context", context), ("issuance", issuance),
    ("issuer", issuer), ("correlation", correlation), ("actor", actor), ("correction", correctionAssertions));

await using var ingressSource = NpgsqlDataSource.Create(User("capture_fixture_ingress"));
await using var workerSource = NpgsqlDataSource.Create(User("capture_fixture_worker"));
await using var controlSource = NpgsqlDataSource.Create(User("capture_fixture_control"));
var policy = new CapturePolicySmoke(new ReviewStore(controlSource), expected, actor, device, profile, issuer, Execute, ct);
await policy.InitializeAsync();
var ingress = new IngressStore(ingressSource);
var worker = new CaptureParseStore(workerSource, actor);
var ready = await ingress.RegisterCaptureSessionAsync(fingerprint,
    new CaptureSessionV2("2.0", assignment.ToString("D"), "1", session.ToString("D"), grant), ct);
Check(ready.Status == 204, "scoped capture session registration");
var temporary = Directory.CreateTempSubdirectory("dc-cap-worker-");
File.SetUnixFileMode(temporary.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
var socket = Path.Combine(temporary.FullName, "p.sock");
var noncePath = Path.Combine(temporary.FullName, "nonce");
var nonce = RandomNumberGenerator.GetBytes(32);
await File.WriteAllBytesAsync(noncePath, nonce, ct);
var start = new ProcessStartInfo
{
    FileName = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet",
    UseShellExecute = false,
    RedirectStandardError = true
};
start.ArgumentList.Add(args[0]);
start.Environment["DC_CAPTURE_PARSER_SOCKET"] = socket;
start.Environment["DC_CAPTURE_PARSER_VERSION"] = "2.0.0";
start.Environment["DC_CAPTURE_PARSER_MANIFEST_SHA256"] = manifest;
start.Environment["DC_CAPTURE_PARSER_NONCE_FILE"] = noncePath;
using var process = Process.Start(start)!;

try
{
    if (operatorCommands)
        await CaptureOperatorSmoke.ProveAsync(new ReviewStore(controlSource), ingress, expected, session, context, fingerprint,
            postgres, Execute, Scalar, ct);
    using var startup = CancellationTokenSource.CreateLinkedTokenSource(ct);
    startup.CancelAfter(TimeSpan.FromSeconds(10));
    while (!Path.Exists(socket))
    {
        if (process.HasExited)
            throw new InvalidOperationException(await process.StandardError.ReadToEndAsync(ct));
        await Task.Delay(50, startup.Token);
    }
    using var parser = new CaptureProcessor([new CaptureDeployment(archive, socket,
        new CaptureParserIdentity("2.0.0", manifest, nonce))]);

    var first = await Accept(1, "EXACT-FINAL", "FINAL", "16.00");
    var lost = await Claim(first);
    await Execute("""
        UPDATE dc.capture_parse_job SET lease_started_at = clock_timestamp() - interval '2 seconds',
            lease_expires_at = clock_timestamp() - interval '1 second' WHERE raw_id = @raw
        """, ("raw", first));
    var recovered = await Claim(first);
    Check(recovered.AttemptNumber == 2 && recovered.AttemptId != lost.AttemptId, "expired lease recovered");
    Check(!await worker.CompleteAsync(lost, CaptureParseDecision.Hold("STALE_FINISH"), ct), "stale token refused");
    await Complete(recovered, "AWAITING_POLICY");
    Check(await Scalar("""
        SELECT right_lexeme || ':' || left_lexeme || ':' || source_status || ':' || mapping_version
        FROM dc.capture_parse_candidate c JOIN dc.capture_parse_attempt a USING(tenant_id,facility_id,raw_id,attempt_id)
        WHERE c.raw_id = @raw
        """, ("raw", first)) is string lexemes && lexemes == "15.0:16.00:FINAL:2.0.0", "verifiable lexical fidelity");
    Check(await Scalar("""
        SELECT parser_manifest_sha256 || ':' || parser_package_sha256 FROM dc.capture_parse_attempt
        WHERE raw_id=@raw AND attempt_number=1
        """, ("raw", first)) is string pinned && pinned == manifest + ":" + archive, "expired exact package preserved");

    if (directReconciliation)
    {
        await DirectReconciliationSmoke.VerifyAsync(new ReviewStore(controlSource), policy, expected, first, Execute, Scalar, ct);
        return;
    }

    var preliminary = await Accept(2, "EXACT-PRELIMINARY", "PRELIMINARY", "16.000");
    await Complete(await Claim(preliminary), "SOURCE_STATUS_PRELIMINARY");
    var withoutPolicy = await policy.EvaluateAsync(first, "without-policy");
    CapturePolicySmoke.ExpectOutcome(withoutPolicy, 201, "HELD", "NO_APPROVED_POLICY");
    await policy.ApprovePolicyAsync("VERIFIED_CONTEXT");
    var eligible = await policy.EvaluateAsync(first, "context-eligible");
    CapturePolicySmoke.ExpectOutcome(eligible, 201, "ELIGIBLE", "VERIFIED_CONTEXT_POLICY");
    CapturePolicySmoke.ExpectOutcome(await policy.EvaluateAsync(first, "context-eligible"),
        200, "ELIGIBLE", "VERIFIED_CONTEXT_POLICY");
    Check(eligible.Payload!.Value.GetProperty("candidate").GetProperty("leftLexeme").GetString() == "16.00",
        "technical snapshot retains exact lexeme");
    CapturePolicySmoke.ExpectOutcome(await policy.EvaluateAsync(preliminary, "prelim"),
        201, "HELD", "SOURCE_STATUS_PRELIMINARY");
    await policy.AssertCrossScopeDeniedAsync(first);
    var correctionRaw = await Accept(3, "EXACT-CORRECTED", "CORRECTED", "16");
    await Complete(await Claim(correctionRaw), "SOURCE_REVISION_REVIEW_REQUIRED");
    if (correctionAssertions)
    {
        await using var relaySource = NpgsqlDataSource.Create(User("capture_fixture_relay"));
        await CaptureCorrectionSmoke.ProveAsync(new ReviewStore(controlSource), relaySource, expected, issuer,
            first, correctionRaw, Execute, Scalar, ct, correctionPublication);
    }
    await Complete(await Claim(await Accept(4, "EXACT-QC", "QC", "16.0")), "SOURCE_NONPATIENT_QC");

    var replay = await Accept(5, "EXACT-FINAL", "FINAL", "16.00");
    Check(await Outcome(replay) == "SOURCE_EVIDENCE_REPEATED", "ingress replay is pre-held");
    Check(await worker.ClaimAsync(expected, ct) is null, "ingress replay never leased");

    var older = await Accept(6, "MID-COLLISION", "FINAL", "15.0");
    var changed = await Accept(7, "MID-COLLISION", "FINAL", "15.1");
    Check(await Outcome(changed) == "SOURCE_MID_CONFLICT", "changed bytes pre-held on ingress");
    await Complete(await Claim(older), "SOURCE_MID_CONFLICT");

    var lateConflictOriginal = await Accept(8, "LATE-COLLISION", "FINAL", "15.0");
    await Complete(await Claim(lateConflictOriginal), "AWAITING_POLICY");
    await Accept(9, "LATE-COLLISION", "FINAL", "15.1");
    CapturePolicySmoke.ExpectOutcome(await policy.EvaluateAsync(lateConflictOriginal, "late-collision"),
        201, "HELD", "SOURCE_MID_CONFLICT");

    var onDemandCommand = Guid.NewGuid();
    await Execute("""
        BEGIN;
        INSERT INTO dc.capture_command (tenant_id,facility_id,command_id,session_id,assignment_id,generation,gateway_id,
            device_id,profile_lock,context_id,context_version,payload,signature,requested_at,deadline_at,state,version)
        VALUES (@tenant,@facility,@command,@session,@assignment,1,@gateway,@device,@profile,@context,1,
            decode('aa','hex'),decode(repeat('aa',256),'hex'),
            clock_timestamp()-interval '1 second',clock_timestamp()+interval '2 minutes','EXECUTING',4);
        INSERT INTO dc.capture_command_event (tenant_id,facility_id,command_id,event_id,version,state,reason_code,
            actor_id,request_digest)
        VALUES (@tenant,@facility,@command,@command,1,'REQUESTED','OPERATOR_REQUEST',@actor,@proof),
            (@tenant,@facility,@command,@event,4,'EXECUTING','EXECUTION_RECORDED',@gateway,@proof);
        COMMIT
        """, ("tenant", expected.TenantId), ("facility", expected.FacilityId), ("command", onDemandCommand),
        ("event", Guid.NewGuid()), ("session", session), ("assignment", assignment), ("gateway", gateway),
        ("device", device), ("profile", profile), ("context", context), ("proof", correlation), ("actor", actor));
    var onDemandRaw = await Accept(10, ReferenceCaptureFrameV2.SourceIdForCommand(onDemandCommand),
        "FINAL", "16.20", commandId: onDemandCommand);
    Check(await worker.ClaimAsync(expected, ct) is null, "on-demand source awaits completed command");
    Check((await policy.EvaluateAsync(onDemandRaw, "before-command-complete")).Code == "CAPTURE_PARSE_PENDING",
        "on-demand pending evidence cannot advance review");
    var completed = await ingress.RecordCaptureStatusAsync(fingerprint, onDemandCommand, new CaptureStatusV2(
        "2.0", session.ToString("D"), Guid.NewGuid().ToString("D"), 4, "COMPLETED", "FRAME_DURABLE"), ct);
    Check(completed.Status == 200, "completed command linked to exact durable frame");
    await Complete(await Claim(onDemandRaw), "AWAITING_POLICY");
    Check((await policy.ReadOperatorResultAsync(onDemandCommand)).Status == 404,
        "the completed command does not expose an unapproved result");
    CapturePolicySmoke.ExpectOutcome(await policy.EvaluateAsync(onDemandRaw, "after-command-complete"),
        201, "ELIGIBLE", "VERIFIED_CONTEXT_POLICY");
    var operatorResult = await policy.ReadOperatorResultAsync(onDemandCommand);
    var published = operatorResult.Payload ?? throw new InvalidOperationException($"Eligible projection unavailable ({operatorResult.Status}).");
    var values = published.GetProperty("observations");
    var exactRevision = await Scalar("""
        SELECT result_id::text || ':' || revision || ':' || representation_sha256
        FROM dc.capture_result_revision WHERE raw_id=@raw
        """, ("raw", onDemandRaw));
    Check(operatorResult.Status == 200 && published.GetProperty("commandId").GetGuid() == onDemandCommand &&
        $"{published.GetProperty("resultId").GetGuid():D}:{published.GetProperty("revision").GetInt32()}:{published.GetProperty("representationSha256").GetString()}" == exactRevision as string &&
        values[0].GetProperty("valueOriginal").GetString() == "15.0" && values[1].GetProperty("valueOriginal").GetString() == "16.20" &&
        values[1].GetProperty("unitProfileDeclared").ValueKind == System.Text.Json.JsonValueKind.Null,
        "originating operator reads the exact published revision, never inferred units");
    await policy.AssertOperatorResultScopeAsync(onDemandCommand);
    var originalRepresentation = (string)(await Scalar("""
        SELECT encode(representation,'hex') FROM dc.capture_result_revision WHERE raw_id=@raw
        """, ("raw", onDemandRaw)) ?? throw new InvalidOperationException("No exact revision to verify."));
    try
    {
        await Execute("""
            WITH altered AS (
                SELECT convert_to(jsonb_set(convert_from(representation,'UTF8')::jsonb,
                    '{panel,observations,0,valueOriginal}',to_jsonb('99.99'::text))::text,'UTF8') AS bytes
                FROM dc.capture_result_revision WHERE raw_id=@raw
            )
            UPDATE dc.capture_result_revision SET representation=altered.bytes,
                representation_sha256=encode(sha256(altered.bytes),'hex')
            FROM altered WHERE raw_id=@raw
            """, ("raw", onDemandRaw));
        Check((await policy.ReadOperatorResultAsync(onDemandCommand)).Status == 404,
            "a valid checksum cannot authorize a result with observations different from its source candidate");
    }
    finally
    {
        await Execute("""
            UPDATE dc.capture_result_revision SET representation=decode(@original,'hex'),
                representation_sha256=encode(sha256(decode(@original,'hex')),'hex') WHERE raw_id=@raw
            """, ("raw", onDemandRaw), ("original", originalRepresentation));
    }

    await policy.RevokePoliciesAsync();
    await policy.ApprovePolicyAsync("MANUAL");
    var manual = await Accept(11, "MANUAL", "FINAL", "16.10");
    await Complete(await Claim(manual), "AWAITING_POLICY");
    var manualReview = await policy.EvaluateAsync(manual, "get-manual-review");
    CapturePolicySmoke.ExpectOutcome(manualReview, 201, "REVIEW_REQUIRED", "TECHNICAL_REVIEW_REQUIRED");
    var evaluation = manualReview.Payload!.Value.GetProperty("outcome").GetProperty("evaluationId").GetString()!;
    var decisions = await Task.WhenAll(policy.DecideAsync(manual, evaluation, true, "manual-a"),
        policy.DecideAsync(manual, evaluation, true, "manual-b"));
    Check(decisions.Count(reply => reply.Status == 201) == 1 &&
        decisions.Count(reply => reply.Status == 409 && reply.Code == "CAPTURE_REVIEW_STALE") == 1,
        "one decision committed for concurrent human review");
    CapturePolicySmoke.ExpectOutcome(decisions.Single(reply => reply.Status == 201),
        201, "ELIGIBLE", "TECHNICALLY_APPROVED");

    var superseded = await Accept(12, "STALE-REVIEW", "FINAL", "15.0");
    await Complete(await Claim(superseded), "AWAITING_POLICY");
    CapturePolicySmoke.ExpectOutcome(await policy.EvaluateAsync(superseded, "get-stale-review"),
        201, "REVIEW_REQUIRED", "TECHNICAL_REVIEW_REQUIRED");
    await policy.ApprovePolicyAsync("EXCEPTION_REVIEW");
    CapturePolicySmoke.ExpectOutcome(await policy.EvaluateAsync(superseded, "ambiguous-policy"),
        201, "HELD", "CAPTURE_POLICY_AMBIGUOUS");
    await policy.RevokePoliciesAsync();
    await policy.ApprovePolicyAsync("MANUAL");
    var supersededReview = await policy.EvaluateAsync(superseded, "new-manual-policy");
    var staleEvaluation = supersededReview.Payload!.Value.GetProperty("outcome").GetProperty("evaluationId").GetString()!;

    await Execute("""
        BEGIN;
        INSERT INTO dc.context_issuance_version(tenant_id,facility_id,context_id,version,source_version,state,source_evidence_sha256,reported_by)
        VALUES (@tenant,@facility,@context,2,2,'ACTIVE',@proof,@actor);
        UPDATE dc.context_issuance SET current_version=2 WHERE context_id=@context;
        COMMIT
        """, ("tenant", expected.TenantId), ("facility", expected.FacilityId), ("context", context),
        ("proof", correlation), ("actor", actor));
    Check((await policy.DecideAsync(superseded, staleEvaluation, true, "stale-review")).Code ==
        "ORIGINAL_CONTEXT_SUPERSEDED", "technical approval rechecks current issuance");
    Check((await policy.ReadOperatorResultAsync(onDemandCommand)).Status == 404,
        "superseded issuance no longer exposes an operator result even with the old command ID");
    CapturePolicySmoke.ExpectOutcome(await policy.EvaluateAsync(superseded, "evaluate-superseded"),
        201, "HELD", "ORIGINAL_CONTEXT_SUPERSEDED");
    CapturePolicySmoke.ExpectOutcome(await policy.EvaluateAsync(first, "committed-immutable"),
        200, "ELIGIBLE", "VERIFIED_CONTEXT_POLICY");
    var obsolete = await Accept(13, "OBSOLETE-ISSUANCE", "FINAL", "17.00");
    Check(await Outcome(obsolete) == "ORIGINAL_CONTEXT_SUPERSEDED", "original issuance hold is preserved");
    Check(await worker.ClaimAsync(expected, ct) is null, "superseded evidence never leased");

    var unavailable = await Accept(14, "EXACT-BUT-NO-PACKAGE", "FINAL", "17.00", contextVersion: 2);
    await Execute("UPDATE dc.capture_parse_profile SET revoked_at=clock_timestamp() WHERE profile_lock=@profile", ("profile", profile));
    await Complete(await Claim(unavailable), "CAPTURE_EXACT_PACKAGE_UNAVAILABLE");
    var expectedPublications = correctionPublication ? 4L : 3L;
    Check(await Scalar("SELECT count(*) FROM dc.capture_technical_outcome WHERE disposition='ELIGIBLE'") is long outcomes &&
        outcomes == expectedPublications, "exact count of immutable eligibility outcomes");
    Check(await Scalar("SELECT count(*) FROM dc.result_revision") is 0L, "parser has no results authority");
    Check(await Scalar("SELECT count(*) FROM dc.outbox") is 0L, "V1 outbox remains unchanged");
    Check(await Scalar("SELECT count(*) FROM dc.capture_result_revision") is long revisions &&
        revisions == expectedPublications, "each eligible outcome created one V2 revision");
    Check(await Scalar("SELECT count(*) FROM dc.capture_result_event") is long events &&
        events == expectedPublications, "each eligible outcome created one V2 event");
    await policy.AssertCanonicalFeedAsync(first, correctionPublication);

    try
    {
        await worker.ClaimAsync(new CaptureWorkerScope(Guid.NewGuid(), Guid.NewGuid()), ct);
        throw new InvalidOperationException("Foreign worker scope did not fail.");
    }
    catch (InvalidOperationException error) when (error.Message == "CAPTURE_WORKER_SCOPE_NOT_GRANTED")
    {
    }

    Console.WriteLine("PASS PostgreSQL DC2 ingress, independent gRPC parser, fenced leases, exact technical decisions, canonical evidence and preserved holds.");

    async Task<CaptureParsingLease> Claim(Guid raw)
    {
        var lease = await worker.ClaimAsync(expected, ct);
        Check(lease?.RawId == raw, "only expected immutable source leased");
        return lease!;
    }

    async Task Complete(CaptureParsingLease lease, string code)
    {
        var result = await parser.ParseAsync(lease, ct);
        Check(await worker.CompleteAsync(lease, result, ct), "fenced worker completion committed");
        Check(await Outcome(lease.RawId) == code, "expected immutable worker disposition " + code);
    }
}
finally
{
    if (!process.HasExited)
        process.Kill(entireProcessTree: true);
    await process.WaitForExitAsync();
    temporary.Delete(recursive: true);
}

async Task<Guid> Accept(int sequence, string mid, string status, string left, int contextVersion = 1, Guid? commandId = null)
{
    var raw = Guid.NewGuid();
    var frame = new ReferenceCaptureFrameV2(commandId.HasValue ? "ON_DEMAND" : "UNSOLICITED",
        mid, commandId, session, context, issuance, contextVersion,
        correlation, status, "15.0", left);
    var bytes = frame.Encode();
    var envelope = new CaptureEvidenceEnvelopeV2("2.0", session.ToString("D"), context.ToString("D"), issuance.ToString("D"),
        contextVersion, correlation, raw.ToString("D"), assignment.ToString("D"), "1",
        sequence.ToString(CultureInfo.InvariantCulture), device.ToString("D"), gateway.ToString("D"), profile,
        WireJson.Utc(DateTimeOffset.UtcNow), bytes.Length, WireJson.Sha256(bytes), Convert.ToBase64String(bytes));
    var accepted = await ingress.AcceptCaptureEvidenceAsync(fingerprint, commandId, envelope, ct);
    Check(accepted.Status == 201 && accepted.Receipt is { Status: "DURABLE_RECEIVED" }, "captured raw/receipt committed");
    return raw;
}

async Task<string?> Outcome(Guid raw) =>
    await Scalar("SELECT outcome_code FROM dc.capture_parse_job WHERE raw_id=@raw", ("raw", raw)) as string;

string User(string role) => new NpgsqlConnectionStringBuilder(postgres) { Username = role }.ConnectionString;

async Task Execute(string sql, params (string Name, object Value)[] parameters)
{
    await using var query = Command(sql, parameters);
    await query.ExecuteNonQueryAsync(ct);
}

async Task<object?> Scalar(string sql, params (string Name, object Value)[] parameters)
{
    await using var query = Command(sql, parameters);
    return await query.ExecuteScalarAsync(ct);
}

NpgsqlCommand Command(string sql, (string Name, object Value)[] parameters)
{
    var query = new NpgsqlCommand(sql, admin);
    foreach (var (name, value) in parameters)
        query.Parameters.AddWithValue(name, value);
    return query;
}

static void Check(bool condition, string description)
{
    if (!condition)
        throw new InvalidOperationException("FAIL " + description);
}
