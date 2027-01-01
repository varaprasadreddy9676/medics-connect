using System.Data.Common;
using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore(NpgsqlDataSource dataSource)
{
    internal async Task<Reply> ScopedAsync(TokenActor actor, string scope, string kind,
        Func<NpgsqlTransaction, Principal, Task<Reply>> operation, CancellationToken ct)
    {
        if (!actor.Scopes.Contains(scope, StringComparer.Ordinal))
            return Reply.Error(403, "SCOPE_FORBIDDEN");

        await using var connection = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);

        var principals = await Rows(tx, """
            SELECT * FROM dc.resolve_principal(@issuer, @subject)
            """, row => new Principal(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2), row.GetString(3),
                row.GetFieldValue<string[]>(4), row.IsDBNull(5) ? null : row.GetGuid(5)), ct,
            ("issuer", actor.Issuer), ("subject", actor.Subject));
        var eligible = principals.Where(p => (actor.Facility is null || p.Facility == actor.Facility) &&
            p.Kind == kind && p.Scopes.Contains(scope, StringComparer.Ordinal)).ToArray();
        if (eligible is not [var principal])
            return Reply.Error(403, "SCOPE_FORBIDDEN");

        await Execute(tx, """
            SELECT set_config('dc.tenant_id', @tenant, true), set_config('dc.facility_id', @facility, true)
            """, ct, ("tenant", principal.Tenant.ToString()), ("facility", principal.Facility.ToString()));

        var reply = await operation(tx, principal);
        await tx.CommitAsync(ct);
        return reply;
    }

    internal static async Task<Reply> IdempotentAsync<T>(NpgsqlTransaction tx, Principal p, string operation,
        string key, T request, Func<Task<Reply>> apply, CancellationToken ct)
    {
        var fingerprint = WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(request, WireJson.Options));
        var lockKey = $"{p.Tenant}:{p.Facility}:{p.Actor}:{operation}:{key}";
        await Execute(tx, "SELECT pg_advisory_xact_lock(hashtextextended(@key, 0))", ct, ("key", lockKey));

        var parameters = Scope(p, ("actor", p.Actor), ("operation", operation), ("idempotency", key));
        var existing = (await Rows(tx, """
            SELECT body_digest, response, response_status, response_code FROM dc.mutation
            WHERE tenant_id = @tenant AND facility_id = @facility AND actor_id = @actor
                AND operation = @operation AND idempotency_key = @idempotency
            """, r => (Digest: r.GetString(0), Response: r.GetString(1), Status: r.GetInt32(2), Code: Text(r, 3)), ct, parameters)).SingleOrDefault();
        if (existing.Digest is not null)
        {
            if (existing.Digest != fingerprint)
                return Reply.Error(409, "IDEMPOTENCY_CONFLICT");
            return existing.Code is { } previousError
                ? Reply.Error(existing.Status, previousError)
                : Reply.Body(200, JsonSerializer.Deserialize<JsonElement>(existing.Response));
        }

        var result = await apply();
        if (result.Status is >= 200 and < 500)
        {
            await Execute(tx, """
                INSERT INTO dc.mutation (tenant_id, facility_id, actor_id, operation, idempotency_key, body_digest,
                    response, response_status, response_code)
                VALUES (@tenant, @facility, @actor, @operation, @idempotency, @digest, CAST(@response AS jsonb),
                    @status, NULLIF(@code, ''))
                """, ct, [.. parameters, ("digest", fingerprint), ("response", result.Payload?.GetRawText() ?? "null"),
                    ("status", result.Status), ("code", result.Code ?? "")]);
        }
        return result;
    }

    private static (string Name, object Value)[] Scope(Principal p, params (string Name, object Value)[] extra) =>
        [("tenant", p.Tenant), ("facility", p.Facility), .. extra];

    private static async Task<List<T>> Rows<T>(NpgsqlTransaction tx, string sql, Func<DbDataReader, T> project,
        CancellationToken ct, params (string Name, object Value)[] parameters)
    {
        await using var command = Command(tx, sql, parameters);
        await using var rows = await command.ExecuteReaderAsync(ct);
        var result = new List<T>();
        while (await rows.ReadAsync(ct))
            result.Add(project(rows));
        return result;
    }

    private static async Task Execute(NpgsqlTransaction tx, string sql, CancellationToken ct,
        params (string Name, object Value)[] parameters)
    {
        await using var command = Command(tx, sql, parameters);
        await command.ExecuteNonQueryAsync(ct);
    }

    private static NpgsqlCommand Command(NpgsqlTransaction tx, string sql, (string Name, object Value)[] parameters)
    {
        var command = new NpgsqlCommand(sql, tx.Connection, tx);
        foreach (var (name, value) in parameters)
            command.Parameters.AddWithValue(name, value);
        return command;
    }

    private static Task AuditAsync(NpgsqlTransaction tx, Principal p, Guid resource, string code, CancellationToken ct) =>
        Execute(tx, """
            INSERT INTO dc.audit (tenant_id, facility_id, actor_id, resource_id, code)
            VALUES (@tenant, @facility, @actor, @resource, @code)
            """, ct, Scope(p, ("actor", p.Actor), ("resource", resource), ("code", code)));

    private static async Task<string> ServerTimeAsync(NpgsqlTransaction tx, CancellationToken ct) =>
        (await Rows(tx, "SELECT clock_timestamp()::timestamptz(3)", r => WireJson.Utc(r.GetDateTime(0)), ct)).Single();
}
