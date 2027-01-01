using System.Globalization;
using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

namespace DeviceConnect.Infrastructure.Postgres;

public sealed record IngestOutcome(int Status, string Code, RawReceipt? Receipt = null, string? ExpectedSequence = null);

public sealed class InvalidGatewayException() : Exception("Gateway authentication required.");

public sealed partial class IngressStore(NpgsqlDataSource dataSource)
{
    public Task<IReadOnlyList<ActiveAssignment>> AssignmentsAsync(string fingerprint, CancellationToken ct) =>
        InGatewayTransactionAsync<IReadOnlyList<ActiveAssignment>>(fingerprint, async (tx, gateway) =>
        {
            await using var command = Command(tx, """
                SELECT assignment_id, generation, device_id, profile_lock, expected_sequence
                FROM dc.assignment
                WHERE tenant_id = @tenant AND facility_id = @facility AND gateway_id = @gateway AND active
                ORDER BY assignment_id, generation
                """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("gateway", gateway.Id));
            await using var rows = await command.ExecuteReaderAsync(ct);
            var result = new List<ActiveAssignment>();
            while (await rows.ReadAsync(ct))
            {
                result.Add(new(rows.GetGuid(0).ToString(), Number(rows.GetInt64(1)), gateway.Id.ToString(),
                    rows.GetGuid(2).ToString(), rows.GetString(3), Number(rows.GetInt64(4))));
            }
            return result;
        }, ct);

    public async Task<IngestOutcome> IngestAsync(string fingerprint, RawEnvelope envelope, CancellationToken ct)
    {
        var bytes = envelope.DecodePayload();
        try
        {
            return await InGatewayTransactionAsync(fingerprint,
                (tx, gateway) => IngestCoreAsync(tx, gateway, envelope, bytes, ct), ct);
        }
        catch (PostgresException exception) when (exception.SqlState is "DA001" or "DA002")
        {
            return new(409, exception.SqlState == "DA001" ? "SEQUENCE_CONFLICT" : "RAW_ID_CONFLICT");
        }
        catch (PostgresException exception) when (exception.SqlState == PostgresErrorCodes.UniqueViolation &&
                                                  exception.ConstraintName == "raw_record_pkey")
        {
            return await InGatewayTransactionAsync<IngestOutcome>(fingerprint, async (tx, gateway) =>
            {
                var existing = await FindRawAsync(tx, gateway, Guid.Parse(envelope.RawId), ct);
                return existing is null
                    ? new(403, "ASSIGNMENT_FORBIDDEN")
                    : await CompareRetryAsync(tx, gateway, envelope, existing, ct);
            }, ct);
        }
    }

    public Task<RawReceipt?> ReceiptAsync(string fingerprint, Guid rawId, CancellationToken ct) =>
        InGatewayTransactionAsync<RawReceipt?>(fingerprint, async (tx, gateway) =>
        {
            var existing = await FindRawAsync(tx, gateway, rawId, ct);
            return existing?.Envelope.GatewayId == gateway.Id.ToString() ? existing.Receipt : null;
        }, ct);

    public Task<bool> HeartbeatAsync(string fingerprint, GatewayHeartbeat sample, CancellationToken ct) =>
        InGatewayTransactionAsync(fingerprint, async (tx, gateway) =>
        {
            if (!sample.IsValid() || sample.GatewayId != gateway.Id.ToString())
                return false;
            foreach (var lane in sample.Assignments)
            {
                await using var assigned = Command(tx, """
                    SELECT EXISTS (
                        SELECT 1 FROM dc.assignment WHERE tenant_id = @tenant AND facility_id = @facility
                        AND assignment_id = @assignment AND generation = @generation AND gateway_id = @gateway
                    )
                    """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("gateway", gateway.Id),
                    ("assignment", Guid.Parse(lane.AssignmentId)), ("generation", Parse(lane.Generation)));
                if (await assigned.ExecuteScalarAsync(ct) is not true)
                    return false;
            }
            await ExecuteAsync(tx, """
                INSERT INTO dc.heartbeat (tenant_id, facility_id, gateway_id, safe_sample)
                VALUES (@tenant, @facility, @gateway, CAST(@sample AS jsonb))
                ON CONFLICT (tenant_id, facility_id, gateway_id) DO UPDATE
                SET observed_at = clock_timestamp(), safe_sample = EXCLUDED.safe_sample
                """, ct, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("gateway", gateway.Id),
                ("sample", JsonSerializer.Serialize(sample, WireJson.Options)));
            return true;
        }, ct);

    private static async Task<IngestOutcome> IngestCoreAsync(
        NpgsqlTransaction tx, Gateway gateway, RawEnvelope envelope, byte[] bytes, CancellationToken ct)
    {
        if (envelope.GatewayId != gateway.Id.ToString())
            return new(403, "ASSIGNMENT_FORBIDDEN");

        var assignment = Guid.Parse(envelope.AssignmentId);
        var generation = Parse(envelope.Generation);
        var rawId = Guid.Parse(envelope.RawId);
        var sequence = Parse(envelope.Sequence);
        var lane = await LockLaneAsync(tx, gateway, assignment, generation, ct);
        if (lane is null || lane.Device.ToString() != envelope.DeviceId)
            return new(403, "ASSIGNMENT_FORBIDDEN");

        var existing = await FindRawAsync(tx, gateway, rawId, ct);
        if (existing is not null)
            return await CompareRetryAsync(tx, gateway, envelope, existing, ct);

        if (!lane.Active)
            return await RefusalAsync(tx, gateway, rawId, 409, "STALE_GENERATION", ct);
        if (lane.ProfileLock != envelope.ProfileLockSha256)
            return await RefusalAsync(tx, gateway, rawId, 422, "PROFILE_LOCK_MISMATCH", ct);
        if (sequence < lane.ExpectedSequence || sequence == long.MaxValue)
            return await RefusalAsync(tx, gateway, rawId, 409, "SEQUENCE_CONFLICT", ct);
        if (sequence > lane.ExpectedSequence)
            return await RefusalAsync(tx, gateway, rawId, 409, "SEQUENCE_GAP", ct, Number(lane.ExpectedSequence));

        await ExecuteAsync(tx, """
            INSERT INTO dc.raw_record
                (tenant_id, facility_id, raw_id, assignment_id, generation, sequence, gateway_id, device_id,
                 profile_lock, envelope, payload)
            VALUES (@tenant, @facility, @raw, @assignment, @generation, @sequence, @gateway, @device,
                    @lock, CAST(@envelope AS jsonb), @payload)
            """, ct, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("raw", rawId),
            ("assignment", assignment), ("generation", generation), ("sequence", sequence),
            ("gateway", gateway.Id), ("device", lane.Device), ("lock", lane.ProfileLock),
            ("envelope", JsonSerializer.Serialize(envelope, WireJson.Options)), ("payload", bytes));

        var receiptId = Guid.NewGuid();
        await using var insertReceipt = Command(tx, """
            INSERT INTO dc.receipt (tenant_id, facility_id, raw_id, receipt_id)
            VALUES (@tenant, @facility, @raw, @receipt) RETURNING received_at
            """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("raw", rawId), ("receipt", receiptId));
        var receivedAt = (DateTime)(await insertReceipt.ExecuteScalarAsync(ct))!;

        await ExecuteAsync(tx, """
            INSERT INTO dc.parse_job (tenant_id, facility_id, raw_id) VALUES (@tenant, @facility, @raw);
            UPDATE dc.assignment SET expected_sequence = @next
            WHERE tenant_id = @tenant AND facility_id = @facility
                AND assignment_id = @assignment AND generation = @generation
            """, ct, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("raw", rawId),
            ("next", sequence + 1), ("assignment", assignment), ("generation", generation));
        await AuditAsync(tx, gateway, rawId, "DURABLE_RECEIVED", ct);
        return new(201, "DURABLE_RECEIVED", MakeReceipt(envelope, receiptId, receivedAt));
    }

    private static async Task<Lane?> LockLaneAsync(NpgsqlTransaction tx, Gateway gateway,
        Guid assignment, long generation, CancellationToken ct)
    {
        await using var command = Command(tx, """
            SELECT device_id, profile_lock, active, expected_sequence FROM dc.assignment
            WHERE tenant_id = @tenant AND facility_id = @facility AND gateway_id = @gateway
                AND assignment_id = @assignment AND generation = @generation
            FOR UPDATE
            """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("gateway", gateway.Id),
            ("assignment", assignment), ("generation", generation));
        await using var rows = await command.ExecuteReaderAsync(ct);
        return await rows.ReadAsync(ct)
            ? new(rows.GetGuid(0), rows.GetString(1), rows.GetBoolean(2), rows.GetInt64(3))
            : null;
    }

    private static async Task<StoredRaw?> FindRawAsync(NpgsqlTransaction tx, Gateway gateway, Guid rawId,
        CancellationToken ct)
    {
        await using var command = Command(tx, """
            SELECT raw.envelope, raw.payload, receipt.receipt_id, receipt.received_at
            FROM dc.raw_record AS raw JOIN dc.receipt AS receipt USING (tenant_id, facility_id, raw_id)
            WHERE raw.tenant_id = @tenant AND raw.facility_id = @facility AND raw.raw_id = @raw
            """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("raw", rawId));
        await using var rows = await command.ExecuteReaderAsync(ct);
        if (!await rows.ReadAsync(ct))
            return null;
        var envelope = JsonSerializer.Deserialize<RawEnvelope>(rows.GetString(0), WireJson.Options)!;
        return new(envelope, rows.GetFieldValue<byte[]>(1), MakeReceipt(envelope, rows.GetGuid(2), rows.GetDateTime(3)));
    }

    private static Task<IngestOutcome> CompareRetryAsync(NpgsqlTransaction tx, Gateway gateway, RawEnvelope envelope,
        StoredRaw existing, CancellationToken ct)
    {
        if (existing.Envelope.GatewayId != gateway.Id.ToString())
            return Task.FromResult(new IngestOutcome(403, "ASSIGNMENT_FORBIDDEN"));
        if (existing.Envelope != envelope || !existing.Bytes.AsSpan().SequenceEqual(envelope.DecodePayload()))
            return RefusalAsync(tx, gateway, Guid.Parse(envelope.RawId), 409, "RAW_ID_CONFLICT", ct);
        return Task.FromResult(new IngestOutcome(200, "DURABLE_RECEIVED", existing.Receipt));
    }

    private static async Task<IngestOutcome> RefusalAsync(NpgsqlTransaction tx, Gateway gateway,
        Guid rawId, int status, string code, CancellationToken ct, string? expectedSequence = null)
    {
        await AuditAsync(tx, gateway, rawId, code, ct);
        return new(status, code, ExpectedSequence: expectedSequence);
    }

    private static Task AuditAsync(NpgsqlTransaction tx, Gateway scope, Guid rawId, string code, CancellationToken ct) =>
        ExecuteAsync(tx, """
            INSERT INTO dc.audit (tenant_id, facility_id, actor_id, resource_id, code)
            VALUES (@tenant, @facility, @gateway, @raw, @code)
            """, ct, ("tenant", scope.Tenant), ("facility", scope.Facility), ("gateway", scope.Id),
            ("raw", rawId), ("code", code));

    private async Task<T> InGatewayTransactionAsync<T>(string fingerprint,
        Func<NpgsqlTransaction, Gateway, Task<T>> operation, CancellationToken ct)
    {
        if (!WireJson.IsDigest(fingerprint))
            throw new InvalidGatewayException();
        await using var connection = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        Gateway gateway;
        await using (var command = Command(tx, "SELECT * FROM dc.resolve_gateway(@fingerprint)", ("fingerprint", fingerprint)))
        await using (var rows = await command.ExecuteReaderAsync(ct))
        {
            if (!await rows.ReadAsync(ct))
                throw new InvalidGatewayException();
            gateway = new(rows.GetGuid(0), rows.GetGuid(1), rows.GetGuid(2));
        }

        await ExecuteAsync(tx, """
            SELECT set_config('dc.tenant_id', @tenant, true), set_config('dc.facility_id', @facility, true)
            """, ct, ("tenant", gateway.Tenant.ToString()), ("facility", gateway.Facility.ToString()));
        var result = await operation(tx, gateway);
        await tx.CommitAsync(ct);
        return result;
    }

    private static async Task ExecuteAsync(NpgsqlTransaction tx, string sql, CancellationToken ct,
        params (string Name, object Value)[] parameters)
    {
        await using var command = Command(tx, sql, parameters);
        await command.ExecuteNonQueryAsync(ct);
    }

    private static NpgsqlCommand Command(NpgsqlTransaction tx, string sql, params (string Name, object Value)[] parameters)
    {
        var command = new NpgsqlCommand(sql, tx.Connection, tx);
        foreach (var (name, value) in parameters)
            command.Parameters.AddWithValue(name, value);
        return command;
    }

    private static RawReceipt MakeReceipt(RawEnvelope envelope, Guid receiptId, DateTime receivedAt) =>
        new("1.0", receiptId.ToString(), envelope.RawId, envelope.AssignmentId, envelope.Generation,
            envelope.Sequence, "DURABLE_RECEIVED", envelope.PayloadSha256, envelope.ByteLength,
            envelope.ProfileLockSha256, WireJson.Utc(receivedAt));

    private static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);
    private static long Parse(string value) => long.Parse(value, NumberStyles.None, CultureInfo.InvariantCulture);
    private sealed record Gateway(Guid Tenant, Guid Facility, Guid Id);
    private sealed record Lane(Guid Device, string ProfileLock, bool Active, long ExpectedSequence);
    private sealed record StoredRaw(RawEnvelope Envelope, byte[] Bytes, RawReceipt Receipt);
}
