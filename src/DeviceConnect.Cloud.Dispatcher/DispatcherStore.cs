using DeviceConnect.Contracts;
using Npgsql;
using NpgsqlTypes;

namespace DeviceConnect.Cloud.Dispatcher;

public sealed class DispatcherStore(NpgsqlDataSource dataSource)
{
    internal Task<bool> IsActiveDirectBindingAsync(RouteScope scope, Guid routeId, Uri origin, string keyId,
        CancellationToken cancellationToken) => InScopeAsync(scope, async transaction =>
    {
        await using var query = Command(transaction, """
            SELECT d.approved_origin, d.key_id
            FROM dc.capture_direct_route r
            JOIN dc.destination d USING (tenant_id, facility_id, destination_id)
            WHERE r.tenant_id=@tenant AND r.facility_id=@facility AND r.destination_id=@destination
                AND r.route_id=@route AND r.enabled AND d.enabled
            """, scope, ("route", routeId));
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            && Uri.TryCreate(reader.GetString(0), UriKind.Absolute, out var approved)
            && approved == origin && reader.GetString(1) == keyId;
    }, cancellationToken);

    public Task<DeliveryLease?> ClaimAsync(RouteScope scope, CancellationToken cancellationToken) =>
        ClaimAsync(scope, null, cancellationToken);

    internal Task<DeliveryLease?> ClaimAsync(RouteScope scope, Guid? captureDirectRouteId, CancellationToken cancellationToken) =>
        InScopeAsync<DeliveryLease?>(scope, async transaction =>
        {
            var tables = DeliveryTables.For(captureDirectRouteId);
            var query = captureDirectRouteId is null ? """
                SELECT d.event_id, d.state, d.attempt_count, d.attempt_limit, d.deadline_at,
                    d.deadline_at <= clock_timestamp(), d.ambiguous_attempt, r.enabled, r.idempotent,
                    r.approved_origin, r.key_id, o.result_id, o.revision, o.event_type, o.body
                FROM dc.delivery AS d
                JOIN dc.destination AS r USING (tenant_id, facility_id, destination_id)
                JOIN dc.outbox AS o USING (tenant_id, facility_id, event_id)
                WHERE d.tenant_id = @tenant AND d.facility_id = @facility AND d.destination_id = @destination
                    AND ((d.state = 'PENDING' AND ((r.enabled AND d.due_at <= clock_timestamp())
                            OR d.deadline_at <= clock_timestamp()))
                        OR (d.state = 'LEASED' AND d.lease_expires_at <= clock_timestamp())
                        OR (d.state = 'TRANSPORT_ACCEPTED' AND d.deadline_at <= clock_timestamp()))
                ORDER BY d.due_at, d.event_id
                FOR UPDATE OF d SKIP LOCKED LIMIT 1
                """ : """
                SELECT d.event_id, d.state, d.attempt_count, d.attempt_limit, d.deadline_at,
                    d.deadline_at <= clock_timestamp(), d.ambiguous_attempt, r.enabled AND b.enabled, r.idempotent,
                    r.approved_origin, r.key_id, e.result_id, e.revision, @event_type, d.event_body
                FROM dc.capture_direct_delivery AS d
                JOIN dc.destination AS r USING (tenant_id, facility_id, destination_id)
                JOIN dc.capture_direct_route AS b USING (tenant_id, facility_id, destination_id, route_id)
                JOIN dc.capture_result_event AS e USING (tenant_id, facility_id, destination_id, event_id)
                WHERE d.tenant_id = @tenant AND d.facility_id = @facility AND d.destination_id = @destination
                    AND d.route_id = @capture_route
                    AND ((d.state = 'PENDING' AND ((r.enabled AND b.enabled AND d.due_at <= clock_timestamp())
                            OR d.deadline_at <= clock_timestamp()))
                        OR (d.state = 'LEASED' AND d.lease_expires_at <= clock_timestamp())
                        OR (d.state = 'TRANSPORT_ACCEPTED' AND d.deadline_at <= clock_timestamp()))
                ORDER BY d.due_at, d.event_id
                FOR UPDATE OF d SKIP LOCKED LIMIT 1
                """;
            await using var select = Command(transaction, query, scope);
            if (captureDirectRouteId is { } routeId)
            {
                select.Parameters.AddWithValue("capture_route", routeId);
                select.Parameters.AddWithValue("event_type", CanonicalCaptureEventV2.EligibleEventType);
            }
            await using var rows = await select.ExecuteReaderAsync(cancellationToken);
            if (!await rows.ReadAsync(cancellationToken))
            {
                return null;
            }

            var eventId = rows.GetGuid(0);
            var previousState = rows.GetString(1);
            var attemptNumber = rows.GetInt32(2);
            var attemptLimit = rows.GetInt32(3);
            var deadline = rows.GetDateTime(4);
            var deadlineExpired = rows.GetBoolean(5);
            var ambiguous = rows.GetBoolean(6) || previousState is "LEASED" or "TRANSPORT_ACCEPTED";
            var active = rows.GetBoolean(7);
            var idempotent = rows.GetBoolean(8);
            var origin = rows.GetString(9);
            var keyId = rows.GetString(10);
            var resultId = rows.GetGuid(11);
            var revision = rows.GetInt32(12);
            var eventType = rows.GetString(13);
            var body = rows.GetFieldValue<byte[]>(14);
            await rows.DisposeAsync();

            var stopReason = previousState == "TRANSPORT_ACCEPTED" ? "APPLICATION_RECEIPT_TIMEOUT" :
                previousState == "LEASED" && !idempotent ? "EXPIRED_AMBIGUOUS_LEASE" :
                !active ? "DESTINATION_DISABLED" :
                deadlineExpired ? "DELIVERY_DEADLINE_EXPIRED" :
                attemptNumber >= attemptLimit ? "DELIVERY_ATTEMPTS_EXHAUSTED" : null;
            if (stopReason is not null)
            {
                await SetStateAsync(transaction, tables.Delivery, scope, eventId, ambiguous ? "UNCERTAIN" : "DEAD_LETTER",
                    stopReason, ambiguous, null, TimeSpan.Zero, cancellationToken);
                await WriteAuditAsync(transaction, scope, eventId, stopReason, cancellationToken);
                return null;
            }

            var token = Guid.NewGuid();
            await using var claim = Command(transaction, $"""
                UPDATE {tables.Delivery} SET state = 'LEASED', attempt_count = attempt_count + 1,
                    lease_token = @token, lease_expires_at = clock_timestamp() + interval '30 seconds',
                    ambiguous_attempt = @ambiguous
                WHERE tenant_id = @tenant AND facility_id = @facility AND destination_id = @destination
                    AND event_id = @event;
                INSERT INTO {tables.Attempt} (
                    tenant_id, facility_id, destination_id, event_id, attempt_id, attempt_number, key_id
                ) VALUES (@tenant, @facility, @destination, @event, @token, @number, @key_id)
                """, scope, ("event", eventId), ("token", token), ("ambiguous", ambiguous),
                ("number", attemptNumber + 1), ("key_id", keyId));
            await claim.ExecuteNonQueryAsync(cancellationToken);
            return new DeliveryLease(scope, eventId, resultId, revision, eventType, body, token,
                attemptNumber + 1, attemptLimit, deadline, idempotent, ambiguous, origin, keyId, captureDirectRouteId);
        }, cancellationToken);

    public Task<bool> CompleteAsync(DeliveryLease lease, SendObservation observation, CancellationToken cancellationToken) =>
        InScopeAsync(lease.Scope, async transaction =>
        {
            var tables = DeliveryTables.For(lease.CaptureDirectRouteId);
            await using var insert = Command(transaction, $"""
                INSERT INTO {tables.Outcome} (
                    tenant_id, facility_id, destination_id, event_id, attempt_id, code, http_status
                ) VALUES (@tenant, @facility, @destination, @event, @attempt, @code, @http)
                ON CONFLICT (tenant_id, facility_id, destination_id, event_id, attempt_id) DO NOTHING
                """, lease.Scope, ("event", lease.EventId), ("attempt", lease.AttemptId), ("code", observation.Code));
            insert.Parameters.Add("http", NpgsqlDbType.Integer).Value = observation.HttpStatus is { } status
                ? status : DBNull.Value;
            if (await insert.ExecuteNonQueryAsync(cancellationToken) == 0)
            {
                return false;
            }

            await using var select = Command(transaction, $"""
                SELECT deadline_at > clock_timestamp()
                FROM {tables.Delivery}
                WHERE tenant_id = @tenant AND facility_id = @facility
                    AND destination_id = @destination AND event_id = @event
                    AND state = 'LEASED' AND lease_token = @fence AND lease_expires_at > clock_timestamp()
                FOR UPDATE
                """, lease.Scope, ("event", lease.EventId), ("fence", lease.AttemptId));
            if (await select.ExecuteScalarAsync(cancellationToken) is not bool beforeDeadline)
            {
                return false;
            }

            var ambiguous = lease.AlreadyAmbiguous || observation.MayHaveApplied;
            var nextState = observation.Outcome == SendOutcome.TransportAccepted
                ? beforeDeadline ? "TRANSPORT_ACCEPTED" : "UNCERTAIN"
                : observation.Retryable && lease.Idempotent && lease.Attempt < lease.AttemptLimit && beforeDeadline
                    ? "PENDING"
                    : ambiguous ? "UNCERTAIN" : "DEAD_LETTER";
            var delay = nextState == "PENDING" ? RetryDelay(lease.Attempt, observation.RetryAfter) : TimeSpan.Zero;
            var error = observation.Outcome == SendOutcome.TransportAccepted
                ? beforeDeadline ? null : "APPLICATION_RECEIPT_TIMEOUT"
                : observation.Code;
            var changed = await SetStateAsync(transaction, tables.Delivery, lease.Scope, lease.EventId, nextState, error, ambiguous,
                lease.AttemptId, delay, cancellationToken);
            if (changed && nextState is ("UNCERTAIN" or "DEAD_LETTER") && error is not null)
            {
                await WriteAuditAsync(transaction, lease.Scope, lease.EventId, error, cancellationToken);
            }

            return changed;
        }, cancellationToken);

    private static TimeSpan RetryDelay(int attempt, TimeSpan? remote)
    {
        var jitter = TimeSpan.FromSeconds(Random.Shared.NextDouble() * Math.Min(60, 2 << Math.Min(5, attempt - 1)));
        return remote is { } delay && delay > jitter ? TimeSpan.FromSeconds(Math.Min(900, delay.TotalSeconds)) : jitter;
    }

    private static async Task<bool> SetStateAsync(
        NpgsqlTransaction transaction, string deliveryTable, RouteScope scope, Guid eventId, string state, string? code, bool ambiguous,
        Guid? fence, TimeSpan delay, CancellationToken cancellationToken)
    {
        await using var update = Command(transaction, $"""
            UPDATE {deliveryTable} SET state = @state, last_error = @error, due_at = clock_timestamp() + @delay,
                ambiguous_attempt = ambiguous_attempt OR @ambiguity, lease_token = NULL, lease_expires_at = NULL
            WHERE tenant_id = @tenant AND facility_id = @facility AND destination_id = @destination
                AND event_id = @event AND (@fence IS NULL OR
                    (state = 'LEASED' AND lease_token = @fence AND lease_expires_at > clock_timestamp()))
            """, scope, ("event", eventId), ("state", state), ("delay", delay), ("ambiguity", ambiguous));
        update.Parameters.Add("fence", NpgsqlDbType.Uuid).Value = fence is { } token ? token : DBNull.Value;
        update.Parameters.Add("error", NpgsqlDbType.Text).Value = code is not null ? code : DBNull.Value;
        return await update.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    private static async Task WriteAuditAsync(
        NpgsqlTransaction transaction, RouteScope scope, Guid eventId, string code, CancellationToken cancellationToken)
    {
        await using var audit = Command(transaction, """
            INSERT INTO dc.audit (tenant_id, facility_id, actor_id, resource_id, code)
            VALUES (@tenant, @facility, @destination, @event, @code)
            """, scope, ("event", eventId), ("code", code));
        await audit.ExecuteNonQueryAsync(cancellationToken);
    }

    private async Task<T> InScopeAsync<T>(
        RouteScope scope, Func<NpgsqlTransaction, Task<T>> operation, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await using var setScope = Command(transaction, """
            SELECT set_config('dc.tenant_id', @tenant::text, true),
                set_config('dc.facility_id', @facility::text, true)
            """, scope);
        await setScope.ExecuteNonQueryAsync(cancellationToken);
        var value = await operation(transaction);
        await transaction.CommitAsync(cancellationToken);
        return value;
    }

    // Interpolated identifiers come exclusively from these fixed schema names.
    private sealed record DeliveryTables(string Delivery, string Attempt, string Outcome)
    {
        private static readonly DeliveryTables Legacy = new("dc.delivery", "dc.delivery_attempt", "dc.delivery_attempt_outcome");
        private static readonly DeliveryTables Capture = new("dc.capture_direct_delivery", "dc.capture_direct_attempt",
            "dc.capture_direct_attempt_outcome");

        internal static DeliveryTables For(Guid? captureRoute) => captureRoute is null ? Legacy : Capture;
    }

    private static NpgsqlCommand Command(
        NpgsqlTransaction transaction, string sql, RouteScope scope, params (string Name, object Value)[] parameters)
    {
        var command = new NpgsqlCommand(sql, transaction.Connection, transaction);
        command.Parameters.AddWithValue("tenant", scope.TenantId);
        command.Parameters.AddWithValue("facility", scope.FacilityId);
        command.Parameters.AddWithValue("destination", scope.DestinationId);
        foreach (var (name, value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }

        return command;
    }
}
