using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Ownership;
using Npgsql;
using NpgsqlTypes;

namespace DeviceConnect.Cloud.RecoveryApi;

internal sealed partial class RecoveryStore
{
    internal async Task<RecoveryReply> ImportAsync(TokenSubject actor, Guid id, HistoricalExport archive,
        CancellationToken ct)
    {
        var preflight = await ScopedAsync(actor, "recovery:import", "IMPORTER", async (tx, p) =>
        {
            var state = await FindCase(tx, p, id, lockRow: false, ct);
            if (state is null || state.Importer != p.Actor)
                return Missing();
            if (state.State != "APPROVED" || state.ApprovalId is null)
                return RecoveryReply.Error(409, "RECOVERY_CASE_NOT_APPROVED");

            var origin = await FindOrigin(tx, p, state.Origin, ct);
            var now = await DatabaseTime(tx, ct);
            if (!OriginStillMatches(state, origin) || !await CurrentGrantIsAvailable(tx, state, now, ct))
                return RecoveryReply.Error(422, "RECOVERY_SOURCE_OR_RECIPIENT_UNAVAILABLE");

            return RecoveryReply.Data(200, new RecoveryPreflight(state, origin!, now));
        }, ct);

        if (preflight.Payload is not RecoveryPreflight expected)
            return preflight;

        try
        {
            ct.ThrowIfCancellationRequested();
            var prepared = keys.Prepare(expected, archive);
            return await ScopedAsync(actor, "recovery:import", "IMPORTER",
                (tx, p) => CommitImport(tx, p, id, expected, prepared, ct), ct);
        }
        catch (OwnershipRefusedException error)
        {
            var status = error.Code is "HISTORICAL_EXPORT_ID_CONFLICT" or "HISTORICAL_ORIGINAL_ID_CONFLICT" or
                "HISTORICAL_INGRESS_CONFLICT" ? 409 : 422;
            return await Rejection(actor, id, status, error.Code, ct);
        }
        catch (PostgresException error) when (error.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            return await Rejection(actor, id, 409, "HISTORICAL_ORIGINAL_ID_CONFLICT", ct);
        }
    }

    private static async Task<RecoveryReply> CommitImport(NpgsqlTransaction tx, RecoveryPrincipal p, Guid id,
        RecoveryPreflight expected, PreparedHistoricalImport prepared, CancellationToken ct)
    {
        var current = await FindCase(tx, p, id, lockRow: true, ct);
        if (current is null || current.Importer != p.Actor)
            return Missing();
        if (current != expected.Case)
            return RecoveryReply.Error(409, "RECOVERY_CASE_VERSION_CONFLICT");

        // The advisory lock applies only to historical imports on this exact original lane.
        await LockAsync(tx, p, "original-lane", $"{current.Plan.Lane.AssignmentId:D}:{current.Plan.Lane.Generation}", ct);
        var now = await DatabaseTime(tx, ct);
        var origin = await FindOrigin(tx, p, current.Origin, ct);
        if (now >= prepared.ExpiresAtUtc || !OriginStillMatches(current, origin) ||
            !SameOriginProof(expected.Origin.Key, origin!.Key) || !await CurrentGrantIsAvailable(tx, current, now, ct))
            return RecoveryReply.Error(422, "RECOVERY_SOURCE_OR_RECIPIENT_UNAVAILABLE");

        var prior = await ScalarAsync<string>(tx, """
            SELECT manifest_sha FROM dc.historical_recovery_export
            WHERE tenant_id = @tenant AND facility_id = @facility AND case_id = @case AND export_id = @export
            """, ct, Scope(p, ("case", id), ("export", prepared.ExportId)));
        if (prior is not null)
        {
            if (prior != prepared.ManifestSha256)
                throw new OwnershipRefusedException("HISTORICAL_EXPORT_ID_CONFLICT");
            return await ExportReply(tx, p, id, prepared.ExportId, 200, ct);
        }

        await ExecuteAsync(tx, """
            INSERT INTO dc.historical_recovery_export (tenant_id, facility_id, case_id, export_id, manifest_sha,
                original_signed_manifest, original_manifest_signature, quarantine_key_id, quarantine_ciphertext)
            VALUES (@tenant, @facility, @case, @export, @digest, @content, @signature, @key, @cipher)
            """, ct, Scope(p, ("case", id), ("export", prepared.ExportId), ("digest", prepared.ManifestSha256),
                ("content", prepared.OriginalManifest.Content), ("signature", prepared.OriginalManifest.DetachedCms),
                ("key", prepared.QuarantineKeyId), ("cipher", prepared.QuarantineCiphertext)));

        for (var position = 0; position < prepared.Records.Count; position++)
        {
            var record = prepared.Records[position];
            await ReconcileRecord(tx, p, current, prepared.ExportId, record, ct);
            await ExecuteAsync(tx, """
                INSERT INTO dc.historical_recovery_export_item(tenant_id, facility_id, case_id, export_id, position, raw_id)
                VALUES (@tenant, @facility, @case, @export, @position, @raw)
                """, ct, Scope(p, ("case", id), ("export", prepared.ExportId), ("position", position), ("raw", record.Entry.RawId)));
        }

        await Audit(tx, p, id, "HISTORICAL_CUSTODY_COMMITTED", ct);
        return await ExportReply(tx, p, id, prepared.ExportId, 201, ct);
    }

    private static async Task ReconcileRecord(NpgsqlTransaction tx, RecoveryPrincipal p, RecoveryCase state,
        Guid export, PreparedHistoricalRecord record, CancellationToken ct)
    {
        var lane = state.Plan.Lane;
        var item = record.Entry;
        var duplicate = await RowsAsync(tx, """
            SELECT raw_id, original_sequence, envelope_sha
            FROM dc.historical_recovery_receipt
            WHERE tenant_id = @tenant AND facility_id = @facility
              AND (raw_id = @raw OR (original_assignment_id = @assignment AND original_generation = @generation
                  AND original_sequence = @sequence))
            """, r => (RawId: r.GetGuid(0), Sequence: r.GetInt64(1), Digest: r.GetString(2)), ct,
            Scope(p, ("raw", item.RawId), ("assignment", lane.AssignmentId), ("generation", lane.Generation),
                ("sequence", item.Sequence)));
        if (duplicate.Count != 0)
        {
            if (duplicate is not [var same] || same.RawId != item.RawId || same.Sequence != item.Sequence ||
                same.Digest != item.EnvelopeSha256)
                throw new OwnershipRefusedException("HISTORICAL_ORIGINAL_ID_CONFLICT");

            return;
        }

        var prior = await RowsAsync(tx, """
            SELECT scope_matches, envelope::text, receipt_id
            FROM dc.recovery_lookup_immutable_ingress(@origin, @raw, @sequence)
            """, r => (Matches: r.GetBoolean(0), Envelope: r.IsDBNull(1) ? null : r.GetString(1),
                Receipt: r.IsDBNull(2) ? (Guid?)null : r.GetGuid(2)), ct, ("origin", state.Origin),
            ("raw", item.RawId), ("sequence", item.Sequence));

        Guid? priorId = null;
        if (prior.Count != 0)
        {
            if (prior is not [var active] || !active.Matches || active.Envelope is null || active.Receipt is not { } receipt)
                throw new OwnershipRefusedException("HISTORICAL_INGRESS_CONFLICT");

            var priorEnvelope = JsonSerializer.Deserialize<RawEnvelope>(active.Envelope, WireJson.Options)
                ?? throw new OwnershipRefusedException("HISTORICAL_INGRESS_CONFLICT");
            if (WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(priorEnvelope, WireJson.Options)) != record.CanonicalEnvelopeSha256 ||
                item.PriorReceiptId is { } promised && promised != receipt)
                throw new OwnershipRefusedException("HISTORICAL_INGRESS_CONFLICT");
            priorId = receipt;
        }
        else if (item.PriorReceiptId is not null)
        {
            throw new OwnershipRefusedException("HISTORICAL_PRIOR_RECEIPT_UNVERIFIED");
        }

        await using var insert = Command(tx, """
            INSERT INTO dc.historical_recovery_receipt
                (tenant_id, facility_id, case_id, export_id, raw_id, receipt_id, original_gateway_id, original_device_id,
                 original_assignment_id, original_generation, original_sequence, original_profile_lock, envelope_sha,
                 status, prior_receipt_id)
            VALUES (@tenant, @facility, @case, @export, @raw, @receipt, @gateway, @device, @assignment, @generation,
                @sequence, @profile, @digest, @status, @prior)
            """, Scope(p, ("case", state.Plan.CaseId), ("export", export), ("raw", item.RawId), ("receipt", Guid.NewGuid()),
                ("gateway", lane.GatewayId), ("device", lane.DeviceId), ("assignment", lane.AssignmentId),
                ("generation", lane.Generation), ("sequence", item.Sequence), ("profile", lane.ProfileLockSha256),
                ("digest", item.EnvelopeSha256), ("status", priorId is not null ? "RECONCILED_EXISTING" : "QUARANTINED")));
        insert.Parameters.AddWithValue("prior", NpgsqlDbType.Uuid, (object?)priorId ?? DBNull.Value);
        await insert.ExecuteNonQueryAsync(ct);
    }

    private static async Task<RecoveryReply> ExportReply(NpgsqlTransaction tx, RecoveryPrincipal p, Guid id, Guid export,
        int status, CancellationToken ct)
    {
        var rows = await RowsAsync(tx, """
            SELECT r.receipt_id, r.raw_id, r.original_sequence, r.status, r.prior_receipt_id
            FROM dc.historical_recovery_export_item i JOIN dc.historical_recovery_receipt r
                ON r.tenant_id = i.tenant_id AND r.facility_id = i.facility_id AND r.raw_id = i.raw_id
            WHERE i.tenant_id = @tenant AND i.facility_id = @facility AND i.case_id = @case AND i.export_id = @export
            ORDER BY i.position
            """, ReadReceipt, ct, Scope(p, ("case", id), ("export", export)));
        return RecoveryReply.Data(status, new { caseId = id, exportId = export, receipts = rows });
    }

    private Task<RecoveryReply> Rejection(TokenSubject actor, Guid id, int status, string code, CancellationToken ct) =>
        ScopedAsync(actor, "recovery:import", "IMPORTER", async (tx, p) =>
        {
            var candidate = await FindCase(tx, p, id, lockRow: false, ct);
            if (candidate?.Importer == p.Actor)
                await Audit(tx, p, id, code, ct);
            return RecoveryReply.Error(status, code);
        }, ct);

    private static bool OriginStillMatches(RecoveryCase saved, RecoveryOrigin? origin) =>
        origin is { Revoked: false } && origin.Key.Lane == saved.Plan.Lane &&
        origin.IsolationEvidence == saved.Plan.IsolationEvidenceSha256;

    private static bool SameOriginProof(HistoricalExportKey validated, HistoricalExportKey current) =>
        validated.Lane == current.Lane && validated.Authority == current.Authority &&
        validated.OriginalAssignmentAuthority == current.OriginalAssignmentAuthority &&
        validated.VerifiedAssignmentAtUtc == current.VerifiedAssignmentAtUtc &&
        validated.OriginalAssignment.Content.AsSpan().SequenceEqual(current.OriginalAssignment.Content) &&
        validated.OriginalAssignment.DetachedCms.AsSpan().SequenceEqual(current.OriginalAssignment.DetachedCms);
}
