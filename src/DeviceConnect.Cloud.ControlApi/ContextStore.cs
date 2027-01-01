using System.Globalization;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static Task<Reply> PutContextAsync(NpgsqlTransaction tx, Principal p, ContextRequest request,
        string idempotency, CancellationToken ct) =>
        IdempotentAsync(tx, p, "context.write", idempotency, request, () => UpdateContextAsync(tx, p, request, ct), ct);

    private static async Task<Reply> UpdateContextAsync(NpgsqlTransaction tx, Principal p, ContextRequest request,
        CancellationToken ct)
    {
        if (request.FacilityId != p.Facility.ToString())
            return Reply.Error(403, "SCOPE_FORBIDDEN");

        var key = $"{p.Tenant}:{p.Facility}:context:{request.Identifier.System}:{request.Identifier.Value}";
        await Execute(tx, "SELECT pg_advisory_xact_lock(hashtextextended(@key, 0))", ct, ("key", key));

        var current = await FindContextAsync(tx, p, request.Identifier.System, request.Identifier.Value, forApproval: false, ct);
        var sourceVersion = Inputs.Number(request.SourceVersion);
        if (current is not null && sourceVersion <= current.SourceVersion)
        {
            if (sourceVersion == current.SourceVersion && current.State == request.State)
                return ContextReply(200, current, request.Identifier);
            return Reply.Error(409, "CONTEXT_VERSION_CONFLICT");
        }

        if (current?.Version == int.MaxValue)
            return Reply.Error(409, "CONTEXT_VERSION_CONFLICT");

        var id = current?.Id ?? Guid.NewGuid();
        var version = current is null ? 1 : current.Version + 1;
        var timestamp = await ServerTimeAsync(tx, ct);
        await Execute(tx, """
            INSERT INTO dc.context_ref (tenant_id, facility_id, context_id, issuer, identifier, current_version)
            VALUES (@tenant, @facility, @id, @issuer, @identifier, @version)
            ON CONFLICT (tenant_id, facility_id, context_id) DO UPDATE SET current_version = EXCLUDED.current_version;
            INSERT INTO dc.context_version
                (tenant_id, facility_id, context_id, version, source_version, state, reported_by, recorded_at)
            VALUES (@tenant, @facility, @id, @version, @source_version, @state, @actor, CAST(@observed AS timestamptz))
            """, ct, Scope(p, ("id", id), ("issuer", request.Identifier.System), ("identifier", request.Identifier.Value),
            ("version", version), ("source_version", sourceVersion), ("state", request.State), ("actor", p.Actor),
            ("observed", timestamp)));

        await AuditAsync(tx, p, id, "CONTEXT_RECORDED", ct);
        return ContextReply(201, new(id, version, sourceVersion, request.State, timestamp), request.Identifier);
    }

    private static async Task<ContextVersion?> FindContextAsync(NpgsqlTransaction tx, Principal p, string issuer,
        string identifier, bool forApproval, CancellationToken ct)
    {
        const string query = """
            SELECT r.context_id, v.version, v.source_version, v.state, v.recorded_at
            FROM dc.context_ref AS r JOIN dc.context_version AS v USING (tenant_id, facility_id, context_id)
            WHERE r.tenant_id = @tenant AND r.facility_id = @facility AND r.issuer = @issuer
                AND r.identifier = @identifier AND v.version = r.current_version
            """;
        return (await Rows(tx, forApproval ? query + " FOR SHARE OF r" : query, r =>
            new ContextVersion(r.GetGuid(0), r.GetInt32(1), r.GetInt64(2), r.GetString(3), WireJson.Utc(r.GetDateTime(4))),
            ct, Scope(p, ("issuer", issuer), ("identifier", identifier)))).SingleOrDefault();
    }

    private static Reply ContextReply(int status, ContextVersion current, Identifier identifier) =>
        Reply.Body(status, new
        {
            contextId = current.Id,
            contextVersion = current.Version,
            identifier = new { system = identifier.System, value = identifier.Value },
            sourceVersion = current.SourceVersion.ToString(CultureInfo.InvariantCulture),
            current.State,
            updatedAtUtc = current.RecordedAt
        });

    private sealed record ContextVersion(Guid Id, int Version, long SourceVersion, string State, string RecordedAt);
}
