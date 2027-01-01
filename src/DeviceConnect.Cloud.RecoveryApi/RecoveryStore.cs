using System.Data.Common;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Ownership;
using Npgsql;

namespace DeviceConnect.Cloud.RecoveryApi;

internal sealed partial class RecoveryStore(NpgsqlDataSource source, RecoveryKeyMaterial keys)
{
    internal Task<RecoveryReply> RequestAsync(TokenSubject actor, CreateRecoveryCase input, CancellationToken ct) =>
        ScopedAsync(actor, "recovery:request", "REQUESTER", async (tx, p) =>
        {
            if (!input.IsValid() || input.ImporterId == p.Actor)
                return RecoveryReply.Error(422, "RECOVERY_REQUEST_INVALID");

            await LockAsync(tx, p, "request", input.CaseId.ToString("D"), ct);
            var existing = await FindCase(tx, p, input.CaseId, lockRow: true, ct);
            var origin = await FindOrigin(tx, p, input.OriginId, ct);
            var now = await DatabaseTime(tx, ct);
            var recipient = await ScalarAsync<string>(tx, """
                SELECT public_key_sha FROM dc.recovery_recipient
                WHERE tenant_id = @tenant AND facility_id = @facility AND key_id = @key AND revoked_at IS NULL
                """, ct, Scope(p, ("key", input.RecipientKeyId)));
            if (origin is null || origin.Revoked || origin.IsolationEvidence != input.IsolationEvidenceSha256 ||
                !await FencedOrigin(tx, input.OriginId, ct) || recipient is null ||
                !await ApprovedRecipient(tx, input.RecipientKeyId, recipient, ct) ||
                !await ActiveImporter(tx, input.ImporterId, ct))
                return RecoveryReply.Error(422, "RECOVERY_SOURCE_OR_RECIPIENT_UNAVAILABLE");

            var plan = new RecoveryPlan(input.CaseId, origin.Key.Lane, input.FirstSequence, input.LastSequence,
                input.ImporterId, input.RecipientKeyId, recipient, input.IsolationEvidenceSha256,
                input.ExpiresAtUtc, input.Reason);
            if (existing is not null)
                return existing.Plan == plan && existing.Origin == input.OriginId && existing.Requester == p.Actor
                    ? await Describe(tx, p, existing, 200, ct)
                    : RecoveryReply.Error(409, "RECOVERY_CASE_CONFLICT");

            if (plan.ExpiresAtUtc <= now || plan.ExpiresAtUtc - now > TimeSpan.FromDays(7))
                return RecoveryReply.Error(422, "RECOVERY_EXPIRY_INVALID");

            await ExecuteAsync(tx, """
                INSERT INTO dc.recovery_case (tenant_id, facility_id, case_id, origin_id, recipient_key_id,
                    requester_id, importer_id, state, version, plan)
                VALUES (@tenant, @facility, @case, @origin, @key, @actor, @importer, 'REQUESTED', 1, CAST(@plan AS jsonb))
                """, ct, Scope(p, ("case", plan.CaseId), ("origin", input.OriginId), ("key", input.RecipientKeyId),
                    ("actor", p.Actor), ("importer", input.ImporterId), ("plan", JsonSerializer.Serialize(plan, WireJson.Options))));
            await Audit(tx, p, plan.CaseId, "RECOVERY_REQUESTED", ct);
            return await Describe(tx, p, new RecoveryCase(plan, input.OriginId, p.Actor, input.ImporterId, null, null,
                "REQUESTED", 1), 201, ct);
        }, ct);

    internal Task<RecoveryReply> ApproveAsync(TokenSubject actor, Guid id, ApprovalRequest input, CancellationToken ct) =>
        ScopedAsync(actor, "recovery:approve", "REVIEWER", async (tx, p) =>
        {
            if (input.SchemaVersion != "2.0" || input.ExpectedVersion != 1 || input.ApprovalId == Guid.Empty)
                return RecoveryReply.Error(422, "RECOVERY_APPROVAL_INVALID");

            var candidate = await FindCase(tx, p, id, lockRow: true, ct);
            if (candidate is null)
                return Missing();
            if (p.Actor == candidate.Requester || p.Actor == candidate.Importer)
                return RecoveryReply.Error(403, "RECOVERY_INDEPENDENT_REVIEW_REQUIRED");
            if (candidate is { State: "APPROVED", Version: 2 } && candidate.Reviewer == p.Actor &&
                candidate.ApprovalId == input.ApprovalId)
                return await Describe(tx, p, candidate, 200, ct);
            if (candidate.State != "REQUESTED" || candidate.Version != input.ExpectedVersion)
                return RecoveryReply.Error(409, "RECOVERY_CASE_VERSION_CONFLICT");

            var now = await DatabaseTime(tx, ct);
            if (!await CurrentGrantIsAvailable(tx, candidate, now, ct))
                return RecoveryReply.Error(422, "RECOVERY_SOURCE_OR_RECIPIENT_UNAVAILABLE");

            await ExecuteAsync(tx, """
                UPDATE dc.recovery_case SET state = 'APPROVED', version = 2,
                    reviewer_id = @actor, approval_id = @approval
                WHERE tenant_id = @tenant AND facility_id = @facility AND case_id = @case
                """, ct, Scope(p, ("case", id), ("actor", p.Actor), ("approval", input.ApprovalId)));
            await Audit(tx, p, id, "RECOVERY_INDEPENDENTLY_APPROVED", ct);
            return await Describe(tx, p, candidate with { State = "APPROVED", Version = 2,
                Reviewer = p.Actor, ApprovalId = input.ApprovalId }, 200, ct);
        }, ct);

    internal Task<RecoveryReply> RevokeAsync(TokenSubject actor, Guid id, RevokeRequest input, CancellationToken ct) =>
        ScopedAsync(actor, "recovery:approve", "REVIEWER", async (tx, p) =>
        {
            if (input.SchemaVersion != "2.0" || input.ExpectedVersion != 2)
                return RecoveryReply.Error(422, "RECOVERY_REVOCATION_INVALID");
            var candidate = await FindCase(tx, p, id, lockRow: true, ct);
            if (candidate is null || candidate.Reviewer != p.Actor)
                return Missing();
            if (candidate.State == "REVOKED")
                return await Describe(tx, p, candidate, 200, ct);
            if (candidate.State != "APPROVED" || candidate.Version != input.ExpectedVersion)
                return RecoveryReply.Error(409, "RECOVERY_CASE_VERSION_CONFLICT");

            await ExecuteAsync(tx, """
                UPDATE dc.recovery_case SET state = 'REVOKED', version = 3
                WHERE tenant_id = @tenant AND facility_id = @facility AND case_id = @case
                """, ct, Scope(p, ("case", id)));
            await Audit(tx, p, id, "RECOVERY_APPROVAL_REVOKED", ct);
            return await Describe(tx, p, candidate with { State = "REVOKED", Version = 3 }, 200, ct);
        }, ct);

    internal Task<RecoveryReply> DetailsAsync(TokenSubject actor, Guid id, CancellationToken ct) =>
        ScopedAsync(actor, "recovery:read", role: null, async (tx, p) =>
        {
            var candidate = await FindCase(tx, p, id, lockRow: false, ct);
            return candidate is not null && candidate.CanRead(p) ? await Describe(tx, p, candidate, 200, ct) : Missing();
        }, ct);

    internal Task<RecoveryReply> ReceiptsAsync(TokenSubject actor, Guid id, long afterSequence, int limit, CancellationToken ct) =>
        ScopedAsync(actor, "recovery:read", role: null, async (tx, p) =>
        {
            var candidate = await FindCase(tx, p, id, lockRow: false, ct);
            if (candidate is null || !candidate.CanRead(p))
                return Missing();

            var result = await RowsAsync(tx, """
                SELECT DISTINCT r.receipt_id, r.raw_id, r.original_sequence, r.status, r.prior_receipt_id
                FROM dc.historical_recovery_export_item i JOIN dc.historical_recovery_receipt r
                    ON r.tenant_id = i.tenant_id AND r.facility_id = i.facility_id AND r.raw_id = i.raw_id
                WHERE i.tenant_id = @tenant AND i.facility_id = @facility AND i.case_id = @case
                    AND r.original_sequence > @after
                ORDER BY r.original_sequence, r.raw_id LIMIT @limit
                """, ReadReceipt, ct, Scope(p, ("case", id), ("after", afterSequence), ("limit", limit + 1)));
            return RecoveryReply.Data(200, new
            {
                caseId = id,
                receipts = result.Take(limit),
                nextAfterSequence = result.Count > limit ? (long?)result[limit - 1].OriginalSequence : null
            });
        }, ct);

    private async Task<RecoveryReply> ScopedAsync(TokenSubject actor, string scope, string? role,
        Func<NpgsqlTransaction, RecoveryPrincipal, Task<RecoveryReply>> execute, CancellationToken ct)
    {
        if (!actor.Scopes.Contains(scope, StringComparer.Ordinal))
            return RecoveryReply.Error(403, "RECOVERY_SCOPE_FORBIDDEN");

        await using var connection = await source.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var eligible = (await RowsAsync(tx, """
            SELECT * FROM dc.resolve_recovery_principal(@issuer, @subject, @client)
            """, row => new RecoveryPrincipal(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2), row.GetString(3)), ct,
            ("issuer", actor.Issuer), ("subject", actor.Subject), ("client", actor.Client)))
            .Where(p => (actor.Facility is null || p.Facility == actor.Facility) && (role is null || p.Role == role))
            .ToArray();
        if (eligible is not [var principal])
            return RecoveryReply.Error(403, "RECOVERY_SCOPE_FORBIDDEN");

        await ExecuteAsync(tx, """
            SELECT set_config('dc.tenant_id', @tenant, true), set_config('dc.facility_id', @facility, true)
            """, ct, ("tenant", principal.Tenant.ToString("D")), ("facility", principal.Facility.ToString("D")));
        var result = await execute(tx, principal);
        await tx.CommitAsync(ct);
        return result;
    }

    private static async Task<RecoveryReply> Describe(NpgsqlTransaction tx, RecoveryPrincipal actor, RecoveryCase state,
        int status, CancellationToken ct)
    {
        long reconciled = await ScalarAsync<long>(tx, """
            SELECT COUNT(DISTINCT raw_id) FROM dc.historical_recovery_export_item
            WHERE tenant_id = @tenant AND facility_id = @facility AND case_id = @case
            """, ct, Scope(actor, ("case", state.Plan.CaseId)));
        return RecoveryReply.Data(status, new
        {
            caseId = state.Plan.CaseId, originId = state.Origin, state.State, state.Version, state.ApprovalId,
            state.Plan.Lane, state.Plan.FirstSequence, state.Plan.LastSequence, state.Plan.RecipientKeyId,
            state.Plan.RecipientPublicKeySha256, state.Plan.ExpiresAtUtc,
            inspectedRecords = reconciled,
            unresolvedSequenceSlots = state.Plan.LastSequence - state.Plan.FirstSequence + 1 - reconciled
        });
    }

    private static async Task<RecoveryCase?> FindCase(NpgsqlTransaction tx, RecoveryPrincipal actor, Guid id, bool lockRow,
        CancellationToken ct)
    {
        const string query = """
            SELECT plan::text, origin_id, requester_id, importer_id, reviewer_id, approval_id, state, version
            FROM dc.recovery_case WHERE tenant_id = @tenant AND facility_id = @facility AND case_id = @case
            """;
        var result = await RowsAsync(tx, lockRow ? query + " FOR UPDATE" : query, RecoveryCase.Read, ct,
            Scope(actor, ("case", id)));
        return result.SingleOrDefault();
    }

    private static async Task<RecoveryOrigin?> FindOrigin(NpgsqlTransaction tx, RecoveryPrincipal actor, Guid id, CancellationToken ct)
    {
        var rows = await RowsAsync(tx, """
            SELECT gateway_id, assignment_id, generation, device_id, profile_lock, original_assignment_sha,
                original_assignment, assignment_signature, assignment_signer_sha, assignment_verified_at,
                assignment_trust_expires_at, export_signer_sha, export_trust_expires_at, isolation_evidence_sha,
                revoked_at IS NOT NULL
            FROM dc.recovery_origin WHERE tenant_id = @tenant AND facility_id = @facility AND origin_id = @origin
            """, r => new RecoveryOrigin(new HistoricalExportKey(
                new HistoricalLane(actor.Tenant, actor.Facility, r.GetGuid(0), r.GetGuid(1), r.GetGuid(3),
                    r.GetInt64(2), r.GetString(4), r.GetString(5)),
                new OwnershipAuthority(OwnershipAuthorityRole.HistoricalExport, r.GetString(11), Time(r, 12), r.GetBoolean(14)),
                new SignedOwnershipDocument(r.GetFieldValue<byte[]>(6), r.GetFieldValue<byte[]>(7)),
                new OwnershipAuthority(OwnershipAuthorityRole.Assignment, r.GetString(8), Time(r, 10), r.GetBoolean(14)),
                Time(r, 9)), r.GetString(13), r.GetBoolean(14)), ct, Scope(actor, ("origin", id)));
        return rows.SingleOrDefault();
    }

    private static async Task<bool> CurrentGrantIsAvailable(NpgsqlTransaction tx, RecoveryCase current,
        DateTimeOffset now, CancellationToken ct) =>
        current.Plan.ExpiresAtUtc > now && await FencedOrigin(tx, current.Origin, ct) &&
        await ApprovedRecipient(tx, current.Plan.RecipientKeyId, current.Plan.RecipientPublicKeySha256, ct) &&
        await ActiveImporter(tx, current.Importer, ct);

    private static Task<bool> FencedOrigin(NpgsqlTransaction tx, Guid id, CancellationToken ct) =>
        ScalarAsync<bool>(tx, "SELECT dc.recovery_origin_is_fenced(@id)", ct, ("id", id));
    private static Task<bool> ActiveImporter(NpgsqlTransaction tx, Guid id, CancellationToken ct) =>
        ScalarAsync<bool>(tx, "SELECT dc.recovery_importer_is_active(@id)", ct, ("id", id));
    private static Task<bool> ApprovedRecipient(NpgsqlTransaction tx, string key, string sha, CancellationToken ct) =>
        ScalarAsync<bool>(tx, "SELECT dc.recovery_recipient_is_approved(@key, @sha)", ct, ("key", key), ("sha", sha));

    private static Task Audit(NpgsqlTransaction tx, RecoveryPrincipal p, Guid id, string code, CancellationToken ct) =>
        ExecuteAsync(tx, """
            INSERT INTO dc.historical_recovery_audit(tenant_id, facility_id, case_id, actor_id, code)
            VALUES (@tenant, @facility, @case, @actor, @code)
            """, ct, Scope(p, ("case", id), ("actor", p.Actor), ("code", code)));

    private static Task LockAsync(NpgsqlTransaction tx, RecoveryPrincipal p, string purpose, string id, CancellationToken ct) =>
        ExecuteAsync(tx, "SELECT pg_advisory_xact_lock(hashtextextended(@name, 0))", ct,
            ("name", $"historical:{p.Tenant:D}:{p.Facility:D}:{purpose}:{id}"));

    private static async Task<DateTimeOffset> DatabaseTime(NpgsqlTransaction tx, CancellationToken ct) =>
        new(await ScalarAsync<DateTime>(tx, "SELECT clock_timestamp()", ct));
    private static DateTimeOffset Time(DbDataReader row, int index) => new(row.GetDateTime(index));
    private static RecoveryReply Missing() => RecoveryReply.Error(404, "RECOVERY_CASE_UNAVAILABLE");

    private static (string Name, object Value)[] Scope(RecoveryPrincipal p, params (string Name, object Value)[] additional) =>
        [("tenant", p.Tenant), ("facility", p.Facility), .. additional];

    private static async Task<List<T>> RowsAsync<T>(NpgsqlTransaction tx, string sql, Func<DbDataReader, T> read,
        CancellationToken ct, params (string Name, object Value)[] parameters)
    {
        await using var query = Command(tx, sql, parameters);
        await using var rows = await query.ExecuteReaderAsync(ct);
        var result = new List<T>();
        while (await rows.ReadAsync(ct))
            result.Add(read(rows));
        return result;
    }

    private static async Task<T> ScalarAsync<T>(NpgsqlTransaction tx, string sql, CancellationToken ct,
        params (string Name, object Value)[] parameters)
    {
        await using var query = Command(tx, sql, parameters);
        return await query.ExecuteScalarAsync(ct) is T value ? value : default!;
    }

    private static async Task ExecuteAsync(NpgsqlTransaction tx, string sql, CancellationToken ct,
        params (string Name, object Value)[] parameters)
    {
        await using var query = Command(tx, sql, parameters);
        await query.ExecuteNonQueryAsync(ct);
    }

    private static NpgsqlCommand Command(NpgsqlTransaction tx, string sql, (string Name, object Value)[] parameters)
    {
        var command = new NpgsqlCommand(sql, tx.Connection, tx);
        foreach (var (name, value) in parameters)
            command.Parameters.AddWithValue(name, value);
        return command;
    }

    private sealed record ReceiptView(Guid ReceiptId, Guid RawId, long OriginalSequence, string Status, Guid? PriorReceiptId);
    private static ReceiptView ReadReceipt(DbDataReader r) =>
        new(r.GetGuid(0), r.GetGuid(1), r.GetInt64(2), r.GetString(3), r.IsDBNull(4) ? null : r.GetGuid(4));
}
