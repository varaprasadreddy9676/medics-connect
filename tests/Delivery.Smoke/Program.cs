using System.Text;
using System.Net;
using System.Text.Json;
using DeviceConnect.Cloud.Dispatcher;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;
using Npgsql;

var applyMigrations = args is ["--synthetic", "--apply-migrations"];
if (args is not ["--synthetic"] && !applyMigrations)
{
    Console.Error.WriteLine("Run against isolated PostgreSQL with --synthetic. Add --apply-migrations only for a new disposable cluster.");
    return 2;
}

await using var admin = OpenSynthetic("DC_TEST_PG_ADMIN");
await using var dispatcher = OpenSynthetic("DC_TEST_PG_DISPATCH");
await using var control = OpenSynthetic("DC_TEST_PG_CONTROL");
using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(45));
var cancellation = deadline.Token;
if (applyMigrations)
{
    foreach (var migration in new[] { "001_ingress.sql", "002_parse.sql", "003_review.sql", "004_dispatch.sql" })
    {
        var sql = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, migration), cancellation);
        await ConnectionScalarAsync(admin, sql, cancellation);
    }
}

var worker = new DispatcherStore(dispatcher);
var runtimeUser = (string)(await ConnectionScalarAsync(dispatcher, "SELECT session_user", cancellation))!;
var retryWorker = await FixtureAsync.CreateRouteAsync(admin, runtimeUser, true, cancellation);
var strictWorker = await FixtureAsync.CreateRouteAsync(admin, runtimeUser, false, cancellation);
var excluded = await FixtureAsync.CreateRouteAsync(admin, null, true, cancellation);
await excluded.AddEventAsync(cancellation);
Require(await worker.ClaimAsync(excluded.Scope, cancellation) is null, "The dispatcher worker read an ungranted tenant.");
Console.WriteLine("PASS dispatcher role rejects ungranted tenant even under scoped session settings.");

var acceptedEvent = await retryWorker.AddEventAsync(cancellation);
var contenders = await Task.WhenAll(worker.ClaimAsync(retryWorker.Scope, cancellation), worker.ClaimAsync(retryWorker.Scope, cancellation));
var one = contenders.OfType<DeliveryLease>().Single();
Require(one.EventId == acceptedEvent && one.Attempt == 1, "Parallel claim was not exclusive.");
Require(await worker.CompleteAsync(one, new SendObservation(SendOutcome.TransportAccepted, 204), cancellation),
    "2xx transport acceptance failed.");
Require(await retryWorker.StateAsync(acceptedEvent, cancellation) == "TRANSPORT_ACCEPTED" &&
    await retryWorker.HasUnresolvedApplicationAsync(acceptedEvent, cancellation),
    "HTTP 2xx was confused with application commit or lost its unresolved evidence.");
await retryWorker.SetDeadlineExpiredAsync(acceptedEvent, cancellation);
Require(await worker.ClaimAsync(retryWorker.Scope, cancellation) is null &&
    await retryWorker.StateAsync(acceptedEvent, cancellation) == "UNCERTAIN",
    "An expired receipt wait did not become uncertain.");
Console.WriteLine("PASS exclusive claims and transport acceptance wait, followed by uncertainty without a durable app receipt.");

var lateAcceptedEvent = await retryWorker.AddEventAsync(cancellation);
var lateAccepted = await worker.ClaimAsync(retryWorker.Scope, cancellation) ??
    throw new InvalidOperationException("Expected a lease that completes after its deadline.");
await retryWorker.SetDeadlineExpiredAsync(lateAcceptedEvent, cancellation);
Require(await worker.CompleteAsync(lateAccepted, new SendObservation(SendOutcome.TransportAccepted, 200), cancellation) &&
    await retryWorker.StateAsync(lateAcceptedEvent, cancellation) == "UNCERTAIN" &&
    await retryWorker.HasUnresolvedApplicationAsync(lateAcceptedEvent, cancellation),
    "2xx after delivery deadline lost its unresolved evidence.");
var lateRetry = await retryWorker.SafeRetryAsync(control, lateAcceptedEvent, Guid.NewGuid(), cancellation);
Require(lateRetry == "REQUEUED", "A documented idempotent route could not retry its unresolved event.");
var lateRepeat = await worker.ClaimAsync(retryWorker.Scope, cancellation) ??
    throw new InvalidOperationException("Expected an explicitly authorized late retry.");
Require(lateRepeat.EventId == lateAcceptedEvent &&
    await worker.CompleteAsync(lateRepeat, new SendObservation(SendOutcome.Rejected, 403), cancellation) &&
    await retryWorker.StateAsync(lateAcceptedEvent, cancellation) == "UNCERTAIN",
    "A later HTTP rejection incorrectly erased earlier unknown application evidence.");

var legacyAcceptedEvent = await retryWorker.AddEventAsync(cancellation);
var legacyAccepted = await worker.ClaimAsync(retryWorker.Scope, cancellation) ??
    throw new InvalidOperationException("Expected a transport-only acceptance fixture.");
Require(await worker.CompleteAsync(legacyAccepted, new SendObservation(SendOutcome.TransportAccepted, 204), cancellation),
    "Transport fixture could not record acceptance.");
await retryWorker.SimulateLegacyAmbiguityFlagAsync(legacyAcceptedEvent, cancellation);
Require(await retryWorker.SafeRetryAsync(control, legacyAcceptedEvent, Guid.NewGuid(), cancellation) == "REQUEUED" &&
    await retryWorker.HasUnresolvedApplicationAsync(legacyAcceptedEvent, cancellation),
    "Requeue discarded transport acceptance evidence from a pre-existing row.");
var legacyRepeat = await worker.ClaimAsync(retryWorker.Scope, cancellation) ??
    throw new InvalidOperationException("Expected the requeued transport-only event.");
Require(legacyRepeat.EventId == legacyAcceptedEvent &&
    await worker.CompleteAsync(legacyRepeat, new SendObservation(SendOutcome.Rejected, 403), cancellation) &&
    await retryWorker.StateAsync(legacyAcceptedEvent, cancellation) == "UNCERTAIN",
    "A retry failed to preserve earlier transport-only evidence.");
Console.WriteLine("PASS post-deadline 2xx and requeued earlier acceptance retain unknown application evidence.");

var expiringEvent = await retryWorker.AddEventAsync(cancellation);
var initial = await worker.ClaimAsync(retryWorker.Scope, cancellation) ??
    throw new InvalidOperationException("Expected initial idempotent lease.");
await retryWorker.ExpireLeaseAsync(expiringEvent, cancellation);
var reclaimed = await worker.ClaimAsync(retryWorker.Scope, cancellation) ??
    throw new InvalidOperationException("Expired idempotent route did not re-lease.");
Require(reclaimed.EventId == initial.EventId && reclaimed.Body.AsSpan().SequenceEqual(initial.Body) &&
    reclaimed.AttemptId != initial.AttemptId && reclaimed.Attempt == 2, "Reclaim changed event evidence or reused attempt ID.");
Require(!await worker.CompleteAsync(initial, new SendObservation(SendOutcome.TransportAccepted, 204), cancellation),
    "Stale completion changed fenced delivery state.");

var otherEvent = await strictWorker.AddEventAsync(cancellation);
var otherLease = await worker.ClaimAsync(strictWorker.Scope, cancellation) ??
    throw new InvalidOperationException("Independent route stopped while the first route was leased.");
Require(otherLease.EventId == otherEvent, "Claim crossed destination scope.");
await strictWorker.ExpireLeaseAsync(otherEvent, cancellation);
Require(await worker.ClaimAsync(strictWorker.Scope, cancellation) is null &&
    await strictWorker.StateAsync(otherEvent, cancellation) == "UNCERTAIN",
    "A possibly transmitted non-idempotent event was sent again.");
var strictRequest = Guid.NewGuid();
Require(await strictWorker.SafeRetryAsync(control, otherEvent, strictRequest, cancellation) == "REFUSED",
    "A non-idempotent ambiguous event was operator-requeued.");
Require(await worker.CompleteAsync(reclaimed,
    new SendObservation(SendOutcome.RateLimited, 429, TimeSpan.FromSeconds(9)), cancellation), "Retryable attempt did not commit.");
Require(await retryWorker.StateAsync(expiringEvent, cancellation) == "PENDING" &&
    await retryWorker.DueAtLeastAsync(expiringEvent, 8, cancellation) &&
    await worker.ClaimAsync(retryWorker.Scope, cancellation) is null, "Retry-After did not fence early retries.");
Console.WriteLine("PASS lease expiry, immutable same-event retry, stale fence, independent route progress, 429 delay, and non-idempotent hold.");
await retryWorker.SetDeadlineExpiredAsync(expiringEvent, cancellation);
Require(await worker.ClaimAsync(retryWorker.Scope, cancellation) is null,
    "The spent fixture event remained eligible for another retry.");

var applicationEvent = await retryWorker.AddEventAsync(cancellation, attemptLimit: 2);
var delivery = await worker.ClaimAsync(retryWorker.Scope, cancellation) ??
    throw new InvalidOperationException("Expected the final evidence suite event.");
Require(delivery.EventId == applicationEvent, "A delayed unrelated retry replaced the fixture event.");
Require(await worker.CompleteAsync(delivery,
    new SendObservation(SendOutcome.RemoteFailure, 503, TimeSpan.FromSeconds(9)), cancellation) &&
    await retryWorker.StateAsync(applicationEvent, cancellation) == "PENDING" &&
    await retryWorker.DueAtLeastAsync(applicationEvent, 8, cancellation) &&
    await worker.ClaimAsync(retryWorker.Scope, cancellation) is null,
    "The first 5xx did not schedule a bounded retry or allowed an early claim.");
await retryWorker.MakeDueAsync(applicationEvent, cancellation);
var automaticRetry = await worker.ClaimAsync(retryWorker.Scope, cancellation) ??
    throw new InvalidOperationException("Expected an automatic retry after the fixture became due.");
Require(automaticRetry.EventId == applicationEvent && automaticRetry.Attempt == 2 &&
    automaticRetry.AttemptId != delivery.AttemptId && automaticRetry.Body.AsSpan().SequenceEqual(delivery.Body),
    "The automatic 5xx retry changed event evidence or reused the attempt identity.");
Require(await worker.CompleteAsync(automaticRetry, new SendObservation(SendOutcome.RemoteFailure, 503), cancellation) &&
    await retryWorker.StateAsync(applicationEvent, cancellation) == "UNCERTAIN" &&
    await worker.ClaimAsync(retryWorker.Scope, cancellation) is null,
    "An exhausted 5xx with unknown application outcome was falsely recorded as rejection.");
var authorizedRetry = Guid.NewGuid();
Require(await retryWorker.SafeRetryAsync(control, applicationEvent, authorizedRetry, cancellation) == "REQUEUED",
    "Authorized same-ID retry did not re-arm the idempotent destination.");
Require(await retryWorker.SafeRetryAsync(control, applicationEvent, authorizedRetry, cancellation) == "REPLAY",
    "Operator retry was not idempotent.");
var retried = await worker.ClaimAsync(retryWorker.Scope, cancellation) ??
    throw new InvalidOperationException("Expected same-event retry following authorized request.");
Require(retried.EventId == applicationEvent && retried.Attempt == 3, "The operator request changed the event identity.");
await retryWorker.CommitReceiptFixtureAsync(control, applicationEvent, cancellation);
Require(!await worker.CompleteAsync(retried, new SendObservation(SendOutcome.TransportAccepted, 200), cancellation) &&
    await retryWorker.StateAsync(applicationEvent, cancellation) == "APPLICATION_CONFIRMED" &&
    await retryWorker.AttemptEvidenceCountAsync(applicationEvent, cancellation) == 3,
    "A late HTTP completion downgraded durable application evidence or lost an immutable attempt.");
Console.WriteLine("PASS bounded 5xx, audited idempotent operator requeue, and receipt-first application confirmation fence.");

var refusedEvent = await retryWorker.AddEventAsync(cancellation);
var refusedLease = await worker.ClaimAsync(retryWorker.Scope, cancellation) ??
    throw new InvalidOperationException("Expected the permanent transport refusal fixture.");
Require(refusedLease.EventId == refusedEvent &&
    await worker.CompleteAsync(refusedLease, new SendObservation(SendOutcome.Rejected, 403), cancellation) &&
    await retryWorker.StateAsync(refusedEvent, cancellation) == "DEAD_LETTER" &&
    !await retryWorker.HasUnresolvedApplicationAsync(refusedEvent, cancellation) &&
    await retryWorker.AttemptEvidenceCountAsync(refusedEvent, cancellation) == 1 &&
    await worker.ClaimAsync(retryWorker.Scope, cancellation) is null,
    "A permanent HTTP refusal with no ambiguous evidence did not dead-letter without retry.");
Console.WriteLine("PASS permanent transport refusal dead-letters without an application outcome or automatic retry.");
return 0;

static NpgsqlDataSource OpenSynthetic(string variable)
{
    var value = Environment.GetEnvironmentVariable(variable);
    if (string.IsNullOrWhiteSpace(value))
    {
        throw new InvalidOperationException($"Missing {variable} for the disposable synthetic PostgreSQL test.");
    }

    var parsed = new NpgsqlConnectionStringBuilder(value);
    var host = parsed.Host ?? string.Empty;
    var isLocalSocket = host.StartsWith("/tmp/", StringComparison.Ordinal) ||
        host.StartsWith("/private/tmp/", StringComparison.Ordinal) ||
        host.StartsWith("/private/var/folders/", StringComparison.Ordinal) ||
        host.StartsWith("/var/folders/", StringComparison.Ordinal);
    var isLoopback = host == "localhost" ||
        (IPAddress.TryParse(host, out var address) && IPAddress.IsLoopback(address));
    if (!isLocalSocket && (!isLoopback || parsed.Database?.StartsWith("dc_delivery_smoke", StringComparison.Ordinal) != true))
    {
        throw new InvalidOperationException("The test requires an ephemeral local socket or named loopback smoke database.");
    }

    return NpgsqlDataSource.Create(parsed.ConnectionString);
}

static async Task<object?> ConnectionScalarAsync(NpgsqlDataSource pool, string sql, CancellationToken cancellationToken)
{
    await using var command = pool.CreateCommand(sql);
    return await command.ExecuteScalarAsync(cancellationToken);
}

static void Require(bool condition, string message)
{
    if (!condition)
    {
        throw new InvalidOperationException(message);
    }
}

internal sealed class FixtureAsync(NpgsqlDataSource admin, RouteScope scope, Guid operatorId)
{
    private const string KeyId = "fixture-key";
    private const string Origin = "https://127.0.0.1:9077/";
    private static readonly string ProfileLock = new('1', 64);

    public RouteScope Scope => scope;

    public static async Task<FixtureAsync> CreateRouteAsync(
        NpgsqlDataSource admin, string? workerName, bool idempotent, CancellationToken cancellationToken)
    {
        var scope = new RouteScope(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var fixture = new FixtureAsync(admin, scope, Guid.NewGuid());
        await fixture.InScopeAsync(admin, async transaction =>
        {
            await using var seed = fixture.Command(transaction, """
                INSERT INTO dc.facility (tenant_id, facility_id) VALUES (@tenant, @facility);
                INSERT INTO dc.destination (tenant_id, facility_id, destination_id, enabled, idempotent, approved_origin, key_id)
                VALUES (@tenant, @facility, @destination, true, @idempotent, @origin, @key_id)
                """, ("idempotent", idempotent), ("origin", Origin), ("key_id", KeyId));
            await seed.ExecuteNonQueryAsync(cancellationToken);
            if (workerName is not null)
            {
                await using var allowed = fixture.Command(transaction, """
                    INSERT INTO dc.worker_scope_grant (worker_name, tenant_id, facility_id)
                    VALUES (@worker::name, @tenant, @facility)
                    """, ("worker", workerName));
                await allowed.ExecuteNonQueryAsync(cancellationToken);
            }

            return 0;
        }, cancellationToken);
        return fixture;
    }

    public Task<Guid> AddEventAsync(CancellationToken cancellationToken, int attemptLimit = 5) =>
        InScopeAsync(admin, async transaction =>
        {
            var gatewayId = Guid.NewGuid();
            var assignmentId = Guid.NewGuid();
            var deviceId = Guid.NewGuid();
            var rawId = Guid.NewGuid();
            var contextId = Guid.NewGuid();
            var attemptId = Guid.NewGuid();
            var decisionId = Guid.NewGuid();
            var resultId = Guid.NewGuid();
            var eventId = Guid.NewGuid();
            var receiptId = Guid.NewGuid();
            var contextIdentifier = $"TEST-CTX-{contextId:N}";
            var fixtureBytes = Encoding.ASCII.GetBytes($"DC1|MID=FIXTURE|CTX={contextIdentifier}|R=1.0|L=2.00\n");
            var raw = new RawEnvelope("1.0", rawId.ToString("D"), gatewayId.ToString("D"), assignmentId.ToString("D"),
                "1", "1", deviceId.ToString("D"), ProfileLock, Guid.NewGuid().ToString("D"), WireJson.Utc(DateTimeOffset.UtcNow),
                "dc.sim.line.v1", "text/plain", "FIXTURE", fixtureBytes.Length, WireJson.Sha256(fixtureBytes),
                Convert.ToBase64String(fixtureBytes));
            var reference = new DirectEvent("1.0", eventId.ToString("D"), DirectDelivery.ReferenceSource,
                DirectDelivery.EligibleEventType, $"results/{resultId:D}", WireJson.Utc(DateTimeOffset.UtcNow), "application/json",
                new EventData(resultId.ToString("D"), 1, DirectDelivery.ResultPath(resultId.ToString("D"), 1)));
            var represented = new EligibleResultV1("1.0", resultId.ToString("D"), 1, "ELIGIBLE", "not-supplied",
                new VerifiedResultContextV1(contextId.ToString("D"), 1, "urn:dc:demo:order", contextIdentifier, "EXACT_VERIFIED"),
                [
                    new ResultObservationV1("iop.right", "right", "R", "1.0", "1.0", null, "mmHg"),
                    new ResultObservationV1("iop.left", "left", "L", "2.00", "2.00", null, "mmHg"),
                ], new ResultProvenanceV1(raw.RawId, receiptId.ToString("D"), ProfileLock, ProfileLock, "1.0.0", null,
                    "device-time-not-provided", raw.ReceivedAtUtc, raw.ReceivedAtUtc, raw.GatewayId, raw.DeviceId,
                    attemptId.ToString("D"), decisionId.ToString("D"), reference.Time, raw.PayloadSha256));
            await using var seed = Command(transaction, """
                INSERT INTO dc.gateway_identity (tenant_id,facility_id,gateway_id,fingerprint)
                VALUES (@tenant,@facility,@gateway,@fingerprint);
                INSERT INTO dc.assignment (tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,profile_lock,active)
                VALUES (@tenant,@facility,@assignment,1,@gateway,@device,@profile,true);
                INSERT INTO dc.raw_record (tenant_id,facility_id,raw_id,assignment_id,generation,sequence,gateway_id,
                    device_id,profile_lock,envelope,payload)
                VALUES (@tenant,@facility,@raw,@assignment,1,1,@gateway,@device,@profile,@envelope::jsonb,@payload);
                INSERT INTO dc.receipt (tenant_id,facility_id,raw_id,receipt_id) VALUES (@tenant,@facility,@raw,@receipt);
                INSERT INTO dc.context_ref (tenant_id,facility_id,context_id,issuer,identifier,current_version)
                VALUES (@tenant,@facility,@context,'urn:dc:demo:order',@context_identifier,1);
                INSERT INTO dc.context_version (tenant_id,facility_id,context_id,version,source_version,state,reported_by)
                VALUES (@tenant,@facility,@context,1,1,'ACTIVE',@actor);
                INSERT INTO dc.parse_attempt (tenant_id,facility_id,raw_id,attempt_id,attempt_number,
                    profile_lock,manifest_sha256,status,reason,started_at)
                VALUES (@tenant,@facility,@raw,@attempt,1,@profile,@profile,'PARSED','FIXTURE',clock_timestamp());
                INSERT INTO dc.parse_candidate (tenant_id,facility_id,raw_id,attempt_id,context_issuer,
                    context_identifier,source_message_id,source_status,right_value,left_value,output_sha256)
                VALUES (@tenant,@facility,@raw,@attempt,'urn:dc:demo:order',@context_identifier,
                    'FIXTURE','not-supplied','1.0','2.00',@profile);
                INSERT INTO dc.technical_decision (tenant_id,facility_id,raw_id,decision_id,attempt_id,context_id,
                    context_version,actor_id,state,reason)
                VALUES (@tenant,@facility,@raw,@decision,@attempt,@context,1,@actor,'ELIGIBLE','Synthetic dispatch fixture');
                INSERT INTO dc.result_revision (tenant_id,facility_id,result_id,revision,decision_id,representation)
                VALUES (@tenant,@facility,@result,1,@decision,@representation::jsonb);
                INSERT INTO dc.outbox (tenant_id,facility_id,event_id,result_id,revision,event_type,body)
                VALUES (@tenant,@facility,@event,@result,1,@event_type,@event_body);
                INSERT INTO dc.delivery (tenant_id,facility_id,destination_id,event_id,attempt_limit)
                VALUES (@tenant,@facility,@destination,@event,@attempt_limit)
                """, ("gateway", gatewayId), ("fingerprint", WireJson.Sha256(gatewayId.ToByteArray())),
                ("assignment", assignmentId), ("device", deviceId), ("profile", ProfileLock), ("raw", rawId),
                ("envelope", JsonSerializer.Serialize(raw, WireJson.Options)), ("payload", fixtureBytes),
                ("receipt", receiptId), ("context", contextId), ("context_identifier", contextIdentifier),
                ("attempt", attemptId), ("decision", decisionId), ("actor", operatorId), ("result", resultId),
                ("representation", JsonSerializer.Serialize(represented, WireJson.Options)), ("event", eventId), ("event_type", DirectDelivery.EligibleEventType),
                ("event_body", JsonSerializer.SerializeToUtf8Bytes(reference, WireJson.Options)), ("attempt_limit", attemptLimit));
            await seed.ExecuteNonQueryAsync(cancellationToken);
            return eventId;
        }, cancellationToken);

    public Task<string?> StateAsync(Guid eventId, CancellationToken cancellationToken) =>
        ScalarAsync<string>(admin, """
            SELECT state FROM dc.delivery WHERE tenant_id=@tenant AND facility_id=@facility
                AND destination_id=@destination AND event_id=@event
            """, eventId, cancellationToken);

    public async Task<bool> DueAtLeastAsync(Guid eventId, int seconds, CancellationToken cancellationToken) =>
        await ScalarAsync<bool>(admin, """
            SELECT due_at >= clock_timestamp() + @seconds * interval '1 second'
            FROM dc.delivery WHERE tenant_id=@tenant AND facility_id=@facility
                AND destination_id=@destination AND event_id=@event
            """, eventId, cancellationToken, ("seconds", seconds));

    public Task<bool> HasUnresolvedApplicationAsync(Guid eventId, CancellationToken cancellationToken) =>
        ScalarAsync<bool>(admin, """
            SELECT ambiguous_attempt FROM dc.delivery WHERE tenant_id=@tenant AND facility_id=@facility
                AND destination_id=@destination AND event_id=@event
            """, eventId, cancellationToken);

    public Task SimulateLegacyAmbiguityFlagAsync(Guid eventId, CancellationToken cancellationToken) =>
        ExecuteAsync(admin, """
            UPDATE dc.delivery SET ambiguous_attempt=false WHERE tenant_id=@tenant AND facility_id=@facility
                AND destination_id=@destination AND event_id=@event
            """, eventId, cancellationToken);

    public Task SetDeadlineExpiredAsync(Guid eventId, CancellationToken cancellationToken) =>
        ExecuteAsync(admin, """
            UPDATE dc.delivery SET deadline_at=clock_timestamp()-interval '1 second'
            WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination AND event_id=@event
            """, eventId, cancellationToken);

    public Task MakeDueAsync(Guid eventId, CancellationToken cancellationToken) =>
        ExecuteAsync(admin, """
            UPDATE dc.delivery SET due_at=clock_timestamp()-interval '1 second'
            WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination AND event_id=@event
            """, eventId, cancellationToken);

    public Task ExpireLeaseAsync(Guid eventId, CancellationToken cancellationToken) =>
        ExecuteAsync(admin, """
            UPDATE dc.delivery SET lease_expires_at=clock_timestamp()-interval '1 second'
            WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination AND event_id=@event
            """, eventId, cancellationToken);

    public Task<string?> SafeRetryAsync(NpgsqlDataSource control, Guid eventId, Guid requestId, CancellationToken cancellationToken) =>
        ScalarAsync<string>(control, """
            SELECT dc.request_delivery_retry(@tenant,@facility,@destination,@event,@actor,@request,@reason)
            """, eventId, cancellationToken, ("actor", operatorId), ("request", requestId),
            ("reason", "Synthetic explicit same-event retry."));

    public Task CommitReceiptFixtureAsync(NpgsqlDataSource control, Guid eventId, CancellationToken cancellationToken) =>
        ExecuteAsync(control, """
            INSERT INTO dc.consumer_receipt (tenant_id,facility_id,destination_id,event_id,receipt_id,outcome,
                external_commit_ref,reported_at,body_digest)
            VALUES (@tenant,@facility,@destination,@event,@receipt,'APPLICATION_CONFIRMED',@commit,clock_timestamp(),@digest);
            UPDATE dc.delivery SET state='APPLICATION_CONFIRMED',lease_token=NULL,lease_expires_at=NULL
            WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination AND event_id=@event
            """, eventId, cancellationToken, ("receipt", Guid.NewGuid()), ("commit", $"synthetic-{eventId:D}"),
            ("digest", WireJson.Sha256(eventId.ToByteArray())));

    public Task<long> AttemptEvidenceCountAsync(Guid eventId, CancellationToken cancellationToken) =>
        ScalarAsync<long>(admin, """
            SELECT count(*) FROM dc.delivery_attempt_outcome WHERE tenant_id=@tenant AND facility_id=@facility
                AND destination_id=@destination AND event_id=@event
            """, eventId, cancellationToken);

    private Task<T?> ScalarAsync<T>(NpgsqlDataSource pool, string sql, Guid eventId, CancellationToken cancellationToken,
        params (string Name, object Value)[] args) =>
        InScopeAsync<T?>(pool, async transaction =>
        {
            await using var command = Command(transaction, sql, [..args, ("event", eventId)]);
            var result = await command.ExecuteScalarAsync(cancellationToken);
            return result is T value ? value : default;
        }, cancellationToken);

    private Task ExecuteAsync(NpgsqlDataSource pool, string sql, Guid eventId, CancellationToken cancellationToken,
        params (string Name, object Value)[] args) =>
        InScopeAsync(pool, async transaction =>
        {
            await using var command = Command(transaction, sql, [..args, ("event", eventId)]);
            await command.ExecuteNonQueryAsync(cancellationToken);
            return 0;
        }, cancellationToken);

    private async Task<T> InScopeAsync<T>(
        NpgsqlDataSource pool, Func<NpgsqlTransaction, Task<T>> execute, CancellationToken cancellationToken)
    {
        await using var connection = await pool.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await using var current = Command(transaction, """
            SELECT set_config('dc.tenant_id', @tenant::text, true), set_config('dc.facility_id', @facility::text, true)
            """);
        await current.ExecuteNonQueryAsync(cancellationToken);
        var result = await execute(transaction);
        await transaction.CommitAsync(cancellationToken);
        return result;
    }

    private NpgsqlCommand Command(
        NpgsqlTransaction transaction, string sql, params (string Name, object Value)[] args)
    {
        var command = new NpgsqlCommand(sql, transaction.Connection, transaction);
        command.Parameters.AddWithValue("tenant", scope.TenantId);
        command.Parameters.AddWithValue("facility", scope.FacilityId);
        command.Parameters.AddWithValue("destination", scope.DestinationId);
        foreach (var (name, value) in args)
        {
            command.Parameters.AddWithValue(name, value);
        }

        return command;
    }
}
