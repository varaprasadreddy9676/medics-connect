using System.Diagnostics;
using System.Net.Sockets;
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
var controlDsn = new NpgsqlConnectionStringBuilder(adminDsn) { Username = "dc_test_control" }.ConnectionString;
await using var admin = new NpgsqlConnection(adminDsn);
await admin.OpenAsync();
await Execute("""
    CREATE ROLE dc_ingress NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_worker NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_control NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_dispatcher NOLOGIN NOBYPASSRLS;
    CREATE ROLE dc_test_control LOGIN NOBYPASSRLS IN ROLE dc_control;
    CREATE ROLE dc_test_worker LOGIN NOBYPASSRLS;
    CREATE ROLE dc_test_ingress LOGIN NOBYPASSRLS;
    GRANT dc_worker TO dc_test_worker;
    GRANT dc_ingress TO dc_test_ingress
    """);
foreach (var migration in new[] { "001_ingress.sql", "002_parse.sql", "003_review.sql", "004_dispatch.sql" })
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
using var parserProcess = StartParser(args[0], socket, manifestDigest, nonceFile);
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
    var originalMeasurements = await Claim(sameMeasurements);
    await Complete(originalMeasurements, processor, "AWAITING_REVIEW");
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
    Check(await Scalar("""
        SELECT (SELECT count(*)=2 AND count(DISTINCT output_sha256)=1 FROM dc.parse_candidate WHERE raw_id=@raw)
            AND EXISTS (SELECT FROM dc.parse_candidate WHERE raw_id=@raw AND attempt_id=@attempt
                AND right_value='15.0' AND left_value='16.00')
            AND EXISTS (SELECT FROM dc.parse_attempt WHERE raw_id=@raw AND attempt_id=@attempt AND status='PARSED')
            AND EXISTS (SELECT FROM dc.raw_record WHERE raw_id=@raw AND payload=@payload)
        """, ("raw", sameMeasurements), ("attempt", originalMeasurements.AttemptId),
        ("payload", Encoding.ASCII.GetBytes("DC1|MID=DISTINCT|CTX=TEST-ORDER-1001|R=15.0|L=16.00\n"))) is true,
        "reprocessing preserves exact bytes, the original attempt and both deterministic candidates");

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
    await ApproveRecoveredWork(processJob);
    Check(await worker.ClaimAsync(scopeA, ct) is null, "processed jobs cannot be claimed");
    Check(await JobOutcome(foreignRecord) is null, "foreign facility job never advanced");
    await VerifyParserTransportFaults();
    await VerifyDeploymentProcessLoss();
    Console.WriteLine("Device Connect PostgreSQL parse worker smoke passed.");

    async Task VerifyParserTransportFaults()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        foreach (var probe in new[] { (HealthySequence: 2, LaneFingerprint: 'e', WaitForDeadline: true, Code: "PARSER_TIMEOUT"),
            (HealthySequence: 3, LaneFingerprint: 'f', WaitForDeadline: false, Code: "PARSER_TEMPORARILY_UNAVAILABLE") })
        {
            var failedLane = NewLane(scopeA, probe.LaneFingerprint, '1');
            await SeedLane(failedLane);
            var faultSocket = Path.Combine(directory.FullName, $"fault-{probe.HealthySequence}.sock");
            var fault = new ParserTransportFault(parserIdentity, probe.WaitForDeadline);
            await using var host = await fault.StartAsync(faultSocket, deadline.Token);
            try
            {
                using var route = new ParseProcessor([new ParserDeployment(packageDigest, faultSocket, parserIdentity)]);
                var raw = await Ingest(failedLane, 1, $"TRANSPORT-FAULT-{probe.HealthySequence}");
                var original = await ingress.ReceiptAsync(failedLane.Fingerprint, raw, ct);
                Check(original is not null, "faulting parser starts from the original ingress receipt");
                var lease = await Claim(raw);
                var pending = route.ParseAsync(lease, deadline.Token);
                await fault.RequestArrived.Task.WaitAsync(deadline.Token);

                var healthy = await Ingest(independent, probe.HealthySequence, $"HEALTHY-WHILE-FAULT-{probe.HealthySequence}");
                await Complete(await Claim(healthy), processor, "AWAITING_REVIEW");
                var outcome = await pending;
                if (probe.WaitForDeadline)
                    await fault.RequestCancelled.Task.WaitAsync(deadline.Token);
                else
                    Check(await fault.OversizedReplyBytes.Task.WaitAsync(deadline.Token) > ParserWire.MaxReplyBytes,
                        "the fault host produced a reply over the real client transport cap");
                Check(await worker.CompleteAsync(lease, outcome, ct) && !await worker.CompleteAsync(lease, outcome, ct),
                    "worker persisted the fault once and fenced duplicate completion");
                Check(await ingress.ReceiptAsync(failedLane.Fingerprint, raw, ct) == original && await Scalar("""
                    SELECT EXISTS (SELECT FROM dc.parse_job WHERE raw_id=@raw AND state='PENDING'
                            AND outcome_code=@code AND failed_attempts=1 AND attempt_count=1 AND candidate_attempt_id IS NULL)
                        AND EXISTS (SELECT FROM dc.parse_attempt WHERE raw_id=@raw AND attempt_id=@attempt
                            AND attempt_number=1 AND status='RETRY' AND reason=@code)
                        AND (SELECT count(*) FROM dc.parse_attempt WHERE raw_id=@raw)=1
                        AND (SELECT count(*) FROM dc.receipt WHERE raw_id=@raw)=1
                        AND NOT EXISTS (SELECT FROM dc.parse_candidate WHERE raw_id=@raw)
                        AND EXISTS (SELECT FROM dc.parse_candidate WHERE raw_id=@healthy)
                    """, ("raw", raw), ("attempt", lease.AttemptId), ("code", probe.Code), ("healthy", healthy)) is true,
                    $"{probe.Code} has one durable retry, no candidate and the exact original receipt while the sibling succeeded");
                // Leave this exact retry evidence in place without letting the fixture lease it in later cases.
                await Execute("UPDATE dc.parse_job SET due_at=clock_timestamp()+interval '5 minutes' WHERE raw_id=@raw", ("raw", raw));
            }
            finally
            {
                using var shutdown = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await host.StopAsync(shutdown.Token);
            }
        }
        Console.WriteLine("PASS actual gRPC parser deadline and oversized reply persist their retry disposition without blocking unrelated work.");
    }

    async Task VerifyDeploymentProcessLoss()
    {
        var siblingManifest = new string('a', 64);
        var siblingPackage = new string('b', 64);
        await Execute("""
            INSERT INTO dc.profile_lock (tenant_id, facility_id, profile_lock, plugin_id, package_version,
                manifest_sha256, parser_package_sha256, mapping_version, context_issuer)
            VALUES (@tenant, @facility, @lock, 'dc.parser.sim-line', '1.0.0', @manifest, @package, '1.0.0', 'urn:dc:demo:order')
            """, ("tenant", scopeA.TenantId), ("facility", scopeA.FacilityId), ("lock", unavailable.ProfileLock),
            ("manifest", siblingManifest), ("package", siblingPackage));
        var siblingSocket = Path.Combine(directory.FullName, "healthy.sock");
        var siblingNonceFile = Path.Combine(directory.FullName, "healthy-nonce");
        var siblingNonce = RandomNumberGenerator.GetBytes(32);
        await File.WriteAllBytesAsync(siblingNonceFile, siblingNonce);
        using var siblingProcess = StartParser(args[0], siblingSocket, siblingManifest, siblingNonceFile);
        try
        {
            await Wait(() => Task.FromResult(Path.Exists(siblingSocket)), siblingProcess);
            using var routes = new ParseProcessor([
                new ParserDeployment(packageDigest, socket, parserIdentity),
                new ParserDeployment(siblingPackage, siblingSocket,
                    new ParserIdentity("dc.parser.sim-line", "1.0.0", siblingManifest, siblingNonce))
            ]);
            var ready = await Ingest(unavailable, 2, "SIBLING-READY");
            await Complete(await Claim(ready), routes, "AWAITING_REVIEW");

            Check(!parserProcess.HasExited, "primary parser process was live before abrupt termination");
            await Stop(parserProcess);
            Check(parserProcess.ExitCode != 0, "primary parser process exited abnormally");

            var failedRecord = await Ingest(main, 10, "PARSER-PROCESS-LOSS");
            var interrupted = await Claim(failedRecord);
            var interruptedOutcome = await routes.ParseAsync(interrupted, ct);
            var healthyRecord = await Ingest(unavailable, 3, "SIBLING-STILL-HEALTHY");
            Check(await worker.CompleteAsync(interrupted, interruptedOutcome, ct) &&
                await JobOutcome(failedRecord) == "PARSER_TEMPORARILY_UNAVAILABLE", "failed deployment schedules retry");
            await Complete(await Claim(healthyRecord), routes, "AWAITING_REVIEW");

            Check(await Scalar("""
                SELECT EXISTS (SELECT FROM dc.parse_attempt WHERE attempt_id = @attempt AND status = 'RETRY')
                    AND EXISTS (SELECT FROM dc.receipt WHERE raw_id = @failed)
                    AND NOT EXISTS (SELECT FROM dc.parse_candidate WHERE raw_id = @failed)
                """, ("attempt", interrupted.AttemptId), ("failed", failedRecord)) is true,
                "abrupt parser loss retains the receipt and records a retry without a candidate");
            Check(!siblingProcess.HasExited, "the sibling parser process stayed live");
            Console.WriteLine("PASS real parser process loss schedules retry while unrelated ingress and parsing continue.");
        }
        finally
        {
            await Stop(siblingProcess);
        }
    }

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
        // Withhold the parser response so the real worker can be killed with a committed lease.
        var blockedSocket = Path.Combine(directory.FullName, "blocked.sock");
        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(blockedSocket));
        listener.Listen(1);
        Guid abandoned;
        using (var interrupted = await StartWorker(blockedSocket))
        {
            try
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                using var connection = await listener.AcceptAsync(deadline.Token);
                abandoned = (Guid)(await Scalar("""
                    SELECT lease_token FROM dc.parse_job WHERE raw_id=@raw AND state='LEASED' AND attempt_count=1
                    """, ("raw", raw)) ?? throw new InvalidOperationException("No committed worker lease."));
                await Stop(interrupted);
                Check(interrupted.ExitCode != 0, "worker process was interrupted");
                Check(await Scalar("""
                    SELECT EXISTS (SELECT FROM dc.receipt WHERE raw_id=@raw)
                        AND NOT EXISTS (SELECT FROM dc.parse_candidate WHERE raw_id=@raw)
                        AND EXISTS (SELECT FROM dc.parse_job WHERE raw_id=@raw AND state='LEASED' AND lease_token=@token)
                    """, ("raw", raw), ("token", abandoned)) is true, "abandoned lease and receipt remain without a candidate");
            }
            finally
            {
                await Stop(interrupted);
            }
        }
        await Execute("""
            UPDATE dc.parse_job SET lease_expires_at = clock_timestamp() - interval '1 second'
            WHERE raw_id=@raw AND state='LEASED' AND lease_token=@token
            """, ("raw", raw), ("token", abandoned));
        using var recovered = await StartWorker(socket);
        try
        {
            await Wait(async () => await JobOutcome(raw) == "AWAITING_REVIEW", recovered);
            Check(await Scalar("""
                SELECT (SELECT count(*) FROM dc.parse_attempt WHERE raw_id=@raw)=2
                    AND EXISTS (SELECT FROM dc.parse_attempt WHERE raw_id=@raw AND attempt_id=@token
                        AND attempt_number=1 AND status='EXPIRED' AND reason='PARSE_LEASE_EXPIRED')
                    AND EXISTS (SELECT FROM dc.parse_attempt WHERE raw_id=@raw AND attempt_number=2 AND status='PARSED')
                    AND (SELECT count(*) FROM dc.parse_candidate WHERE raw_id=@raw)=1
                    AND (SELECT count(*) FROM dc.receipt WHERE raw_id=@raw)=1
                """, ("raw", raw), ("token", abandoned)) is true, "restart recovered the input once after lease expiry");
        }
        finally
        {
            await Stop(recovered);
        }
    }

    async Task ApproveRecoveredWork(Guid raw)
    {
        const string authority = "https://localhost/synthetic-worker-smoke";
        const string contextScope = "context:write";
        const string reviewScope = "technical:approve";
        const string detailScope = "technical:review";
        var contextActor = new TokenActor(authority, "fixture-context", [contextScope], scopeA.FacilityId);
        var reviewer = new TokenActor(authority, "fixture-reviewer", [reviewScope, detailScope], scopeA.FacilityId);
        var destination = Guid.NewGuid();
        await Execute("""
            INSERT INTO dc.destination VALUES (@tenant,@facility,@destination,TRUE,TRUE,'https://127.0.0.1:9446/','synthetic-worker');
            INSERT INTO dc.control_principal (issuer,subject,tenant_id,facility_id,actor_id,actor_kind,allowed_scopes)
            VALUES (@issuer,@context,@tenant,@facility,gen_random_uuid(),'CONTEXT_CLIENT',ARRAY['context:write']),
                (@issuer,@reviewer,@tenant,@facility,gen_random_uuid(),'HUMAN',ARRAY['technical:approve','technical:review']);
            """, ("tenant", scopeA.TenantId), ("facility", scopeA.FacilityId), ("destination", destination),
            ("issuer", authority), ("context", contextActor.Subject), ("reviewer", reviewer.Subject));

        await using var control = NpgsqlDataSource.Create(controlDsn);
        var store = new ReviewStore(control);
        var context = new ContextRequest("1.0", scopeA.FacilityId.ToString("D"),
            new Identifier("urn:dc:demo:order", "TEST-ORDER-1001"), null, "1", "ACTIVE");
        var assertion = await store.ScopedAsync(contextActor, contextScope, "CONTEXT_CLIENT",
            (tx, p) => ReviewStore.PutContextAsync(tx, p, context, "recovered-worker-context", ct), ct);
        Check(assertion.Status == 201, "scoped issuer persisted the exact recovered record's context");
        var contextId = assertion.Payload!.Value.GetProperty("contextId").GetGuid();
        var detail = await store.ScopedAsync(reviewer, detailScope, "HUMAN",
            (tx, p) => ReviewStore.DetailAsync(tx, p, raw, ct), ct);
        Check(detail.Status == 200 && detail.Payload!.Value.GetProperty("expectedVersion").GetInt32() == 2,
            "operator reviews the second attempt after the interrupted lease");
        var request = new ApproveRequest("1.0", detail.Payload!.Value.GetProperty("expectedVersion").GetInt32(),
            contextId.ToString("D"), 1, "Recovered synthetic source verified.");
        Task<Reply> Approve(string key) => store.ScopedAsync(reviewer, reviewScope, "HUMAN",
            (tx, p) => ReviewStore.ApproveAsync(tx, p, raw, request, key, ct), ct);

        var keys = new[] { "recovered-worker-approval-a", "recovered-worker-approval-b" };
        var replies = await Task.WhenAll(keys.Select(Approve));
        Check(replies.Count(reply => reply.Status == 201) == 1 &&
            replies.Count(reply => reply is { Status: 409, Code: "REVIEW_VERSION_CONFLICT" }) == 1,
            $"concurrent approval of the recovered raw record commits only once ({string.Join(", ", replies.Select(reply => $"{reply.Status}:{reply.Code}"))})");
        var winning = Array.FindIndex(replies, reply => reply.Status == 201);
        var accepted = replies[winning].Payload!.Value;
        var replay = await Approve(keys[winning]);
        Check(replay.Status == 200 && replay.Payload is { } body &&
            new[] { "reviewId", "technicalApprovalId", "resultId", "revision", "eventId" }
                .All(field => body.GetProperty(field).GetRawText() == accepted.GetProperty(field).GetRawText()) &&
            accepted.GetProperty("reviewId").GetGuid() == raw && accepted.GetProperty("revision").GetInt32() == 1,
            "approval retry returns the original raw, approval, result, revision and event identities");

        Check(await Scalar("""
            SELECT (SELECT count(*) FROM dc.technical_decision WHERE tenant_id=@tenant AND facility_id=@facility)=1
                AND (SELECT count(*) FROM dc.result_revision WHERE tenant_id=@tenant AND facility_id=@facility)=1
                AND (SELECT count(*) FROM dc.outbox WHERE tenant_id=@tenant AND facility_id=@facility)=1
                AND (SELECT count(*) FROM dc.delivery WHERE tenant_id=@tenant AND facility_id=@facility)=1
                AND EXISTS (
                    SELECT FROM dc.parse_job j
                    JOIN dc.parse_attempt a USING (tenant_id,facility_id,raw_id)
                    JOIN dc.parse_candidate c USING (tenant_id,facility_id,raw_id,attempt_id)
                    JOIN dc.receipt r USING (tenant_id,facility_id,raw_id)
                    JOIN dc.technical_decision d USING (tenant_id,facility_id,raw_id,attempt_id)
                    JOIN dc.result_revision v USING (tenant_id,facility_id,decision_id)
                    JOIN dc.outbox o USING (tenant_id,facility_id,result_id,revision)
                    JOIN dc.delivery l USING (tenant_id,facility_id,event_id)
                    WHERE j.raw_id=@raw AND a.attempt_id=j.candidate_attempt_id
                        AND a.attempt_number=2 AND a.status='PARSED'
                        AND d.decision_id=@decision AND d.context_id=@context AND d.context_version=1
                        AND v.result_id=@result AND v.revision=1 AND o.event_id=@event AND l.destination_id=@destination
                        AND v.representation->'provenance'->>'parseAttemptId'=a.attempt_id::text
                        AND v.representation->'provenance'->>'receiptId'=r.receipt_id::text
                        AND (convert_from(o.body,'UTF8')::jsonb)->>'id'=o.event_id::text
                )
            """, ("tenant", scopeA.TenantId), ("facility", scopeA.FacilityId), ("raw", raw), ("context", contextId),
            ("decision", accepted.GetProperty("technicalApprovalId").GetGuid()), ("result", accepted.GetProperty("resultId").GetGuid()),
            ("event", accepted.GetProperty("eventId").GetGuid()), ("destination", destination)) is true,
            "one eligible revision and event preserve the recovered candidate attempt and original receipt provenance");
        Console.WriteLine("PASS killed worker recovery, exact issuer context, concurrent technical approval and stable eligible event replay.");
    }

    async Task<Process> StartWorker(string parserSocket)
    {
        var deployment = Path.Combine(directory.FullName, "deployments.json");
        await File.WriteAllBytesAsync(deployment, JsonSerializer.SerializeToUtf8Bytes(new[]
        {
            new { pluginId = "dc.parser.sim-line", packageVersion = "1.0.0", manifestSha256 = manifestDigest,
                packageSha256 = packageDigest, socketPath = parserSocket, nonceFile }
        }));
        var start = StartFor(args[1]);
        start.Environment["DC_WORKER_TENANT_ID"] = scopeA.TenantId.ToString("D");
        start.Environment["DC_WORKER_FACILITY_ID"] = scopeA.FacilityId.ToString("D");
        start.Environment["DC_WORKER_ACTOR_ID"] = Guid.NewGuid().ToString("D");
        start.Environment["DC_WORKER_POSTGRES"] = workerDsn;
        start.Environment["DC_WORKER_PARSERS_FILE"] = deployment;
        return Process.Start(start) ?? throw new InvalidOperationException("Worker process did not start.");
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

static Process StartParser(string assembly, string socket, string manifest, string nonceFile)
{
    var start = StartFor(assembly);
    start.Environment["DC_PARSER_SOCKET"] = socket;
    start.Environment["DC_PARSER_VERSION"] = "1.0.0";
    start.Environment["DC_PARSER_MANIFEST_SHA256"] = manifest;
    start.Environment["DC_PARSER_NONCE_FILE"] = nonceFile;
    return Process.Start(start)!;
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
