using DeviceConnect.Infrastructure.Postgres;
using Npgsql;
using NpgsqlTypes;

namespace DeviceConnect.Artifacts;

public sealed record ArtifactSite(Guid TenantId, Guid FacilityId);
internal sealed record GatewayScope(Guid TenantId, Guid FacilityId, Guid GatewayId)
{
    public ArtifactSite Site => new(TenantId, FacilityId);
}

internal static class ArtifactDb
{
    public static async Task<T> GatewayAsync<T>(NpgsqlDataSource db, string fingerprint,
        Func<NpgsqlTransaction, GatewayScope, Task<T>> operation, CancellationToken cancellationToken)
    {
        if (!DeviceConnect.Contracts.WireJson.IsDigest(fingerprint))
        {
            throw new InvalidGatewayException();
        }

        await using var connection = await db.OpenConnectionAsync(cancellationToken);
        await using var tx = await connection.BeginTransactionAsync(cancellationToken);
        await using var authorization = Command(tx, "SELECT * FROM dc.resolve_gateway(@fingerprint)", ("fingerprint", fingerprint));
        GatewayScope scope;
        await using (var record = await authorization.ExecuteReaderAsync(cancellationToken))
        {
            if (!await record.ReadAsync(cancellationToken))
            {
                throw new InvalidGatewayException();
            }

            scope = new GatewayScope(record.GetGuid(0), record.GetGuid(1), record.GetGuid(2));
        }

        await BindScopeAsync(tx, scope.Site, cancellationToken);
        var result = await operation(tx, scope);
        await tx.CommitAsync(cancellationToken);
        return result;
    }

    public static async Task<T> SiteAsync<T>(NpgsqlDataSource db, ArtifactSite scope,
        Func<NpgsqlTransaction, Task<T>> operation, CancellationToken cancellationToken)
    {
        await using var connection = await db.OpenConnectionAsync(cancellationToken);
        await using var tx = await connection.BeginTransactionAsync(cancellationToken);
        await BindScopeAsync(tx, scope, cancellationToken);
        var result = await operation(tx);
        await tx.CommitAsync(cancellationToken);
        return result;
    }

    public static async Task<int> ExecuteAsync(
        NpgsqlTransaction tx, string sql, CancellationToken cancellationToken, params (string, object)[] args)
    {
        await using var command = Command(tx, sql, args);
        return await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public static NpgsqlCommand Command(NpgsqlTransaction tx, string sql, params (string Name, object Value)[] args)
    {
        var command = new NpgsqlCommand(sql, tx.Connection, tx);
        foreach (var (key, value) in args)
        {
            if (value is not null)
            {
                command.Parameters.AddWithValue(key, value);
            }
            else
            {
                command.Parameters.Add(key, NpgsqlDbType.Text).Value = DBNull.Value;
            }
        }

        return command;
    }

    public static (string, object)[] Scoped(ArtifactSite site, params (string, object)[] args) =>
        [("tenant", site.TenantId), ("facility", site.FacilityId), ..args];

    public static (string, object)[] ForGateway(GatewayScope scope, params (string, object)[] args) =>
        Scoped(scope.Site, [("gateway", scope.GatewayId), ..args]);

    public static Task<int> AuditAsync(NpgsqlTransaction tx, ArtifactSite scope, Guid actor, Guid resource,
        string code, CancellationToken cancellationToken) =>
        ExecuteAsync(tx, """
            INSERT INTO dc.audit (tenant_id, facility_id, actor_id, resource_id, code)
            VALUES (@tenant, @facility, @actor, @resource, @code)
            """, cancellationToken, Scoped(scope, ("actor", actor), ("resource", resource), ("code", code)));

    private static Task<int> BindScopeAsync(NpgsqlTransaction tx, ArtifactSite scope, CancellationToken cancellationToken) =>
        ExecuteAsync(tx, "SELECT set_config('dc.tenant_id', @tenant::text, true), set_config('dc.facility_id', @facility::text, true)",
            cancellationToken, Scoped(scope));
}
