using System.Globalization;
using System.Security.Cryptography;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static Task<Reply> IssueContextAsync(NpgsqlTransaction tx, Principal p, IssueContextRequest request,
        string key, CancellationToken ct) =>
        IdempotentAsync(tx, p, "context.v2.issue", key, request, () => CreateIssuanceAsync(tx, p, request, ct), ct);

    internal static Task<Reply> IssueRevisionAsync(NpgsqlTransaction tx, Principal p, Guid id, IssueRevisionRequest request,
        string key, CancellationToken ct) =>
        IdempotentAsync(tx, p, "context.v2.revise", key, new { id, request },
            () => AppendRevisionAsync(tx, p, id, request, ct), ct);

    private static async Task<Reply> CreateIssuanceAsync(NpgsqlTransaction tx, Principal p, IssueContextRequest request,
        CancellationToken ct)
    {
        if (!await IssuerGrantedAsync(tx, p, request.Issuer, ct))
            return Reply.Error(403, "CONTEXT_ISSUER_FORBIDDEN");

        var issuance = Guid.Parse(request.IssuanceId);
        await LockIssueKeyAsync(tx, $"{p.Tenant}:{p.Facility}:issuance-id:{issuance}", ct);
        await LockExternalIdentifierAsync(tx, p, request.Issuer, request.IdentifierType, request.ExternalIdentifier, ct);
        var exists = (await Rows(tx, """
            SELECT EXISTS (
                SELECT 1 FROM dc.context_issuance WHERE tenant_id = @tenant AND facility_id = @facility
                    AND (issuance_id = @issuance OR
                         (issuer = @issuer AND identifier_type = @type AND external_identifier = @external
                          AND current_state = 'ACTIVE'))
            )
            """, row => row.GetBoolean(0), ct, Scope(p, ("issuance", issuance), ("issuer", request.Issuer),
            ("type", request.IdentifierType), ("external", request.ExternalIdentifier)))).Single();
        if (exists)
            return Reply.Error(409, "ISSUANCE_CONFLICT");

        var context = Guid.NewGuid();
        var correlationToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        var correlationDigest = WireJson.Sha256(System.Text.Encoding.ASCII.GetBytes(correlationToken));
        var source = Inputs.Number(request.SourceVersion);
        var at = await ServerTimeAsync(tx, ct);
        await Execute(tx, """
            INSERT INTO dc.context_issuance
                (tenant_id, facility_id, context_id, issuance_id, issuer, identifier_type, external_identifier,
                 subject_issuer, subject_identifier, correlation_sha256, current_version, current_state)
            VALUES (@tenant, @facility, @context, @issuance, @issuer, @type, @external,
                NULLIF(@subject_issuer, ''), NULLIF(@subject_value, ''), @digest, 1, 'ACTIVE');
            INSERT INTO dc.context_issuance_version
                (tenant_id, facility_id, context_id, version, source_version, state, source_evidence_sha256,
                 reported_by, recorded_at)
            VALUES (@tenant, @facility, @context, 1, @source, 'ACTIVE', @evidence, @actor, CAST(@at AS timestamptz))
            """, ct, Scope(p, ("context", context), ("issuance", issuance), ("issuer", request.Issuer),
            ("type", request.IdentifierType), ("external", request.ExternalIdentifier),
            ("subject_issuer", request.SubjectRef?.System ?? ""), ("subject_value", request.SubjectRef?.Value ?? ""),
            ("digest", correlationDigest), ("source", source), ("evidence", request.SourceEvidenceSha256),
            ("actor", p.Actor), ("at", at)));
        await AuditAsync(tx, p, context, "CONTEXT_ISSUANCE_CREATED", ct);
        return Reply.Body(201, new
        {
            schemaVersion = "2.0", contextId = context, issuanceId = issuance, contextVersion = 1,
            state = "ACTIVE", request.SourceVersion, correlationToken, correlationSha256 = correlationDigest, recordedAtUtc = at
        });
    }

    private static async Task<Reply> AppendRevisionAsync(NpgsqlTransaction tx, Principal p,
        Guid id, IssueRevisionRequest request, CancellationToken ct)
    {
        var beforeLock = await FindIssuanceAsync(tx, p, id, ct);
        if (beforeLock is null || !await IssuerGrantedAsync(tx, p, beforeLock.Issuer, ct))
            return Reply.Error(404, "NOT_FOUND");

        await LockExternalIdentifierAsync(tx, p, beforeLock.Issuer, beforeLock.Type, beforeLock.ExternalValue, ct);
        var current = (await FindIssuanceAsync(tx, p, id, ct))!;
        var source = Inputs.Number(request.SourceVersion);
        if (current.Version != request.ExpectedVersion || current.Version == int.MaxValue ||
            current.State != "ACTIVE" || source <= current.SourceVersion)
            return Reply.Error(409, "ISSUANCE_VERSION_CONFLICT");

        var next = current.Version + 1;
        var at = await ServerTimeAsync(tx, ct);
        await Execute(tx, """
            INSERT INTO dc.context_issuance_version
                (tenant_id, facility_id, context_id, version, source_version, state, source_evidence_sha256,
                 reported_by, recorded_at)
            VALUES (@tenant, @facility, @context, @next, @source, @state, @evidence, @actor, CAST(@at AS timestamptz));
            UPDATE dc.context_issuance SET current_version = @next, current_state = @state
            WHERE tenant_id = @tenant AND facility_id = @facility AND context_id = @context
            """, ct, Scope(p, ("context", id), ("next", next), ("source", source), ("state", request.State),
            ("evidence", request.SourceEvidenceSha256), ("actor", p.Actor), ("at", at)));
        await AuditAsync(tx, p, id, "CONTEXT_ISSUANCE_VERSION_RECORDED", ct);
        return Reply.Body(201, new
        {
            schemaVersion = "2.0", contextId = id, current.IssuanceId, contextVersion = next,
            sourceVersion = source.ToString(CultureInfo.InvariantCulture), request.State, recordedAtUtc = at
        });
    }

    private static Task LockExternalIdentifierAsync(NpgsqlTransaction tx, Principal p, string issuer, string type,
        string externalValue, CancellationToken ct) =>
        LockIssueKeyAsync(tx, $"{p.Tenant}:{p.Facility}:issuance:{issuer}:{type}:{externalValue}", ct);

    private static Task LockIssueKeyAsync(NpgsqlTransaction tx, string key, CancellationToken ct) =>
        Execute(tx, "SELECT pg_advisory_xact_lock(hashtextextended(@key, 0))", ct, ("key", key));

    private static async Task<bool> IssuerGrantedAsync(NpgsqlTransaction tx, Principal p, string issuer, CancellationToken ct) =>
        (await Rows(tx, """
            SELECT dc.lock_context_issuer_grant(@tenant, @facility, @actor, @issuer)
            """, row => row.GetBoolean(0), ct, Scope(p, ("actor", p.Actor), ("issuer", issuer)))).Single();

    private static async Task<CurrentIssuance?> FindIssuanceAsync(NpgsqlTransaction tx, Principal p, Guid id, CancellationToken ct) =>
        (await Rows(tx, """
            SELECT i.issuance_id, i.issuer, i.identifier_type, i.external_identifier,
                i.current_version, i.current_state, v.source_version
            FROM dc.context_issuance i JOIN dc.context_issuance_version v USING (tenant_id, facility_id, context_id)
            WHERE i.tenant_id = @tenant AND i.facility_id = @facility AND i.context_id = @context
                AND v.version = i.current_version
            """, row => new CurrentIssuance(row.GetGuid(0), row.GetString(1), row.GetString(2), row.GetString(3),
                row.GetInt32(4), row.GetString(5), row.GetInt64(6)), ct, Scope(p, ("context", id)))).SingleOrDefault();

    private sealed record CurrentIssuance(Guid IssuanceId, string Issuer, string Type, string ExternalValue,
        int Version, string State, long SourceVersion);
}
