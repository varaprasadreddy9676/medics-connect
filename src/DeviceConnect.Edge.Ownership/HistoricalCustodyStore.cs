using System.Security.Cryptography;
using System.Text.Json;
using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Edge.Ownership;

/// <summary>
/// Separate reference custody journal. It never writes or advances the active ingress lane or delivery state.
/// </summary>
public sealed class HistoricalCustodyStore
{
    private readonly string connectionString;

    public HistoricalCustodyStore(string databasePath)
    {
        if (!Path.IsPathFullyQualified(databasePath))
            throw new ArgumentException("An absolute protected quarantine database path is required.", nameof(databasePath));

        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            ForeignKeys = true,
            Pooling = false,
            DefaultTimeout = 5
        }.ToString();

        using var connection = OwnershipSqlite.Open(connectionString);
        using var create = connection.CreateCommand();
        create.CommandText = """
            CREATE TABLE IF NOT EXISTS recovery_case (
                tenant TEXT NOT NULL, facility TEXT NOT NULL, case_id TEXT NOT NULL,
                requester TEXT NOT NULL, approver TEXT, approval_id TEXT,
                version INTEGER NOT NULL CHECK (version BETWEEN 1 AND 3),
                state TEXT NOT NULL CHECK (state IN ('REQUESTED','APPROVED','REVOKED')),
                plan BLOB NOT NULL CHECK (length(plan) BETWEEN 1 AND 4096),
                PRIMARY KEY (tenant, facility, case_id),
                CHECK ((state = 'REQUESTED' AND approver IS NULL AND approval_id IS NULL) OR
                       (state <> 'REQUESTED' AND approver IS NOT NULL AND approval_id IS NOT NULL AND approver <> requester))
            );
            CREATE TABLE IF NOT EXISTS recovery_export (
                tenant TEXT NOT NULL, facility TEXT NOT NULL, case_id TEXT NOT NULL,
                export_id TEXT NOT NULL, manifest_sha TEXT NOT NULL CHECK (length(manifest_sha) = 64),
                quarantine_ciphertext TEXT NOT NULL CHECK (length(quarantine_ciphertext) BETWEEN 256 AND 8388608),
                PRIMARY KEY (tenant, facility, case_id, export_id),
                FOREIGN KEY (tenant, facility, case_id) REFERENCES recovery_case
            );
            CREATE TABLE IF NOT EXISTS historical_receipt (
                tenant TEXT NOT NULL, facility TEXT NOT NULL, case_id TEXT NOT NULL, export_id TEXT NOT NULL,
                raw_id TEXT NOT NULL, assignment_id TEXT NOT NULL, generation INTEGER NOT NULL CHECK (generation > 0),
                original_sequence INTEGER NOT NULL CHECK (original_sequence > 0),
                envelope_sha TEXT NOT NULL CHECK (length(envelope_sha) = 64),
                receipt_id TEXT NOT NULL, prior_receipt_id TEXT,
                status TEXT NOT NULL CHECK (status IN ('QUARANTINED','RECONCILED_EXISTING')),
                PRIMARY KEY (tenant, raw_id),
                UNIQUE (tenant, facility, assignment_id, generation, original_sequence),
                UNIQUE (tenant, facility, raw_id),
                FOREIGN KEY (tenant, facility, case_id, export_id) REFERENCES recovery_export,
                CHECK ((status = 'RECONCILED_EXISTING') = (prior_receipt_id IS NOT NULL))
            );
            CREATE TABLE IF NOT EXISTS recovery_export_item (
                tenant TEXT NOT NULL, facility TEXT NOT NULL, case_id TEXT NOT NULL, export_id TEXT NOT NULL,
                position INTEGER NOT NULL CHECK (position >= 0), raw_id TEXT NOT NULL,
                PRIMARY KEY (tenant, facility, case_id, export_id, position),
                FOREIGN KEY (tenant, facility, case_id, export_id) REFERENCES recovery_export,
                FOREIGN KEY (tenant, facility, raw_id) REFERENCES historical_receipt (tenant, facility, raw_id)
            );
            CREATE TABLE IF NOT EXISTS recovery_activity (
                tenant TEXT NOT NULL, facility TEXT NOT NULL, case_id TEXT NOT NULL,
                event_id TEXT NOT NULL, actor_id TEXT NOT NULL, code TEXT NOT NULL, occurred_at TEXT NOT NULL,
                PRIMARY KEY (tenant, facility, case_id, event_id),
                FOREIGN KEY (tenant, facility, case_id) REFERENCES recovery_case
            );
            """;
        create.ExecuteNonQuery();
    }

    public void Request(RecoveryActor actor, RecoveryPlan plan, DateTimeOffset now)
    {
        RequireActor(actor, RecoveryCapability.Request);
        if (!plan.IsValid(now) || actor.TenantId != plan.Lane.TenantId || actor.FacilityId != plan.Lane.FacilityId)
            throw new OwnershipRefusedException("RECOVERY_CASE_SCOPE_REFUSED");

        using var connection = OwnershipSqlite.Open(connectionString);
        using var transaction = connection.BeginTransaction(deferred: false);
        if (ReadCase(transaction, actor, plan.CaseId) is { } existing)
        {
            if (existing.Plan != plan || existing.Requester != actor.SubjectId)
                throw new OwnershipRefusedException("RECOVERY_CASE_CONFLICT");
            return;
        }

        using var command = CaseCommand(transaction, actor, plan.CaseId, """
            INSERT INTO recovery_case (tenant, facility, case_id, requester, version, state, plan)
            VALUES ($tenant, $facility, $case, $actor, 1, 'REQUESTED', $plan)
            """);
        command.Parameters.AddWithValue("$plan", JsonSerializer.SerializeToUtf8Bytes(plan, WireJson.Options));
        command.ExecuteNonQuery();
        Audit(transaction, actor, plan.CaseId, "RECOVERY_REQUESTED", now);
        transaction.Commit();
    }

    public void Approve(RecoveryActor actor, ApproveRecovery approval, DateTimeOffset now)
    {
        RequireActor(actor, RecoveryCapability.IndependentlyApprove);
        if (approval.ApprovalId == Guid.Empty)
            throw new OwnershipRefusedException("RECOVERY_APPROVAL_REFUSED");

        using var connection = OwnershipSqlite.Open(connectionString);
        using var transaction = connection.BeginTransaction(deferred: false);
        var state = ReadCase(transaction, actor, approval.CaseId);
        if (state is null || !state.Plan.IsValid(now) || state.Requester == actor.SubjectId)
            throw new OwnershipRefusedException("RECOVERY_APPROVAL_REFUSED");

        if (state.State == "APPROVED" && state.ApprovalId == approval.ApprovalId && state.Approver == actor.SubjectId &&
            state.Version == approval.ExpectedVersion + 1)
            return;

        if (state.State != "REQUESTED" || state.Version != approval.ExpectedVersion)
            throw new OwnershipRefusedException("RECOVERY_APPROVAL_VERSION_CONFLICT");

        using var command = CaseCommand(transaction, actor, approval.CaseId, """
            UPDATE recovery_case SET state = 'APPROVED', approver = $actor, approval_id = $approval, version = 2
            WHERE tenant = $tenant AND facility = $facility AND case_id = $case AND state = 'REQUESTED'
            """);
        command.Parameters.AddWithValue("$approval", Id(approval.ApprovalId));
        command.ExecuteNonQuery();
        Audit(transaction, actor, approval.CaseId, "RECOVERY_INDEPENDENTLY_APPROVED", now);
        transaction.Commit();
    }

    public void Revoke(RecoveryActor actor, Guid caseId, int expectedVersion, DateTimeOffset now)
    {
        RequireActor(actor, RecoveryCapability.IndependentlyApprove);
        using var connection = OwnershipSqlite.Open(connectionString);
        using var transaction = connection.BeginTransaction(deferred: false);
        var state = ReadCase(transaction, actor, caseId);
        if (state is null || state.State != "APPROVED" || state.Version != expectedVersion)
            throw new OwnershipRefusedException("RECOVERY_APPROVAL_VERSION_CONFLICT");

        using var command = CaseCommand(transaction, actor, caseId, """
            UPDATE recovery_case SET state = 'REVOKED', version = 3
            WHERE tenant = $tenant AND facility = $facility AND case_id = $case AND state = 'APPROVED'
            """);
        command.ExecuteNonQuery();
        Audit(transaction, actor, caseId, "RECOVERY_REVOKED", now);
        transaction.Commit();
    }

    public IReadOnlyList<HistoricalReceipt> Import(RecoveryActor actor, Guid caseId, HistoricalExport archive,
        HistoricalExportKey exportAuthority, RSA approvedRecipient, RSA quarantinePublicKey, string quarantineKeyId,
        Func<HistoricalLane, Guid, PriorIngressEvidence?> findScopedOriginal, TimeProvider clock)
    {
        RequireActor(actor, RecoveryCapability.ImportToQuarantine);
        ArgumentNullException.ThrowIfNull(findScopedOriginal);
        var now = clock.GetUtcNow().ToUniversalTime();
        var approved = CurrentAuthorizedCase(actor, caseId, now);
        try
        {
            var imported = PortableHistoricalArchive.Validate(archive, approved.Plan, approved.ApprovalId!.Value,
                exportAuthority, approvedRecipient, quarantinePublicKey, quarantineKeyId, now);
            return CommitImport(actor, caseId, approved, imported, findScopedOriginal, clock);
        }
        catch (OwnershipRefusedException error)
        {
            // Refusal auditing is independent of any rolled-back staging writes.
            using var connection = OwnershipSqlite.Open(connectionString);
            using var transaction = connection.BeginTransaction(deferred: false);
            Audit(transaction, actor, caseId, error.Code, clock.GetUtcNow().ToUniversalTime());
            transaction.Commit();
            throw;
        }
    }

    private RecoveryCase CurrentAuthorizedCase(RecoveryActor actor, Guid caseId, DateTimeOffset now)
    {
        using var connection = OwnershipSqlite.Open(connectionString);
        using var transaction = connection.BeginTransaction();
        return RequireApprovedCase(transaction, actor, caseId, now);
    }

    private IReadOnlyList<HistoricalReceipt> CommitImport(RecoveryActor actor, Guid caseId, RecoveryCase approved,
        PortableHistoricalArchive.ValidatedExport imported, Func<HistoricalLane, Guid, PriorIngressEvidence?> original,
        TimeProvider clock)
    {
        using var connection = OwnershipSqlite.Open(connectionString);
        using var transaction = connection.BeginTransaction(deferred: false);
        var now = clock.GetUtcNow().ToUniversalTime();
        var current = RequireApprovedCase(transaction, actor, caseId, now);
        if (current != approved)
            throw new OwnershipRefusedException("RECOVERY_APPROVAL_VERSION_CONFLICT");
        if (now >= imported.ExpiresAtUtc)
            throw new OwnershipRefusedException("HISTORICAL_MANIFEST_EXPIRED");

        using (var prior = CaseCommand(transaction, actor, caseId, """
            SELECT manifest_sha FROM recovery_export
            WHERE tenant = $tenant AND facility = $facility AND case_id = $case AND export_id = $export
            """))
        {
            prior.Parameters.AddWithValue("$export", Id(imported.ExportId));
            if (prior.ExecuteScalar() is string digest)
                return digest == imported.ManifestSha256
                    ? ExistingExport(transaction, actor, caseId, imported.ExportId)
                    : throw new OwnershipRefusedException("HISTORICAL_EXPORT_ID_CONFLICT");
        }

        using (var write = CaseCommand(transaction, actor, caseId, """
            INSERT INTO recovery_export(tenant, facility, case_id, export_id, manifest_sha, quarantine_ciphertext)
            VALUES($tenant, $facility, $case, $export, $manifest, $ciphertext)
            """))
        {
            write.Parameters.AddWithValue("$export", Id(imported.ExportId));
            write.Parameters.AddWithValue("$manifest", imported.ManifestSha256);
            write.Parameters.AddWithValue("$ciphertext", imported.QuarantineCiphertext);
            write.ExecuteNonQuery();
        }

        var receipts = new List<HistoricalReceipt>(imported.Records.Count);
        for (var position = 0; position < imported.Records.Count; position++)
        {
            var record = imported.Records[position];
            var receipt = FindOrRecord(transaction, actor, current.Plan, imported.ExportId, record, original);
            using var row = CaseCommand(transaction, actor, caseId, """
                INSERT INTO recovery_export_item(tenant, facility, case_id, export_id, position, raw_id)
                VALUES($tenant, $facility, $case, $export, $position, $raw)
                """);
            row.Parameters.AddWithValue("$export", Id(imported.ExportId));
            row.Parameters.AddWithValue("$position", position);
            row.Parameters.AddWithValue("$raw", Id(receipt.RawId));
            row.ExecuteNonQuery();
            receipts.Add(receipt);
        }

        Audit(transaction, actor, caseId, "HISTORICAL_CUSTODY_RECONCILED", now);
        transaction.Commit();
        return receipts;
    }

    private static HistoricalReceipt FindOrRecord(SqliteTransaction transaction, RecoveryActor actor, RecoveryPlan plan,
        Guid exportId, PortableHistoricalArchive.ValidatedRecord record, Func<HistoricalLane, Guid, PriorIngressEvidence?> original)
    {
        var entry = record.SignedEntry;
        using (var find = CaseCommand(transaction, actor, plan.CaseId, """
            SELECT receipt_id, case_id, export_id, raw_id, original_sequence, status, prior_receipt_id,
                facility, assignment_id, generation, envelope_sha
            FROM historical_receipt
            WHERE tenant = $tenant AND (raw_id = $raw OR
                (facility = $facility AND assignment_id = $assignment AND generation = $generation AND original_sequence = $sequence))
            """))
        {
            BindRecord(find, plan.Lane, entry);
            using var reader = find.ExecuteReader();
            if (reader.Read())
            {
                var existing = ReadReceipt(reader);
                if (existing.RawId != entry.RawId || existing.OriginalSequence != entry.Sequence ||
                    reader.GetString(7) != Id(plan.Lane.FacilityId) || reader.GetString(8) != Id(plan.Lane.AssignmentId) ||
                    reader.GetInt64(9) != plan.Lane.Generation || reader.GetString(10) != entry.EnvelopeSha256)
                    throw new OwnershipRefusedException("HISTORICAL_ORIGINAL_ID_CONFLICT");
                return existing;
            }
        }

        var previous = original(plan.Lane, entry.RawId);
        if (previous is not null &&
            (previous.Lane != plan.Lane || previous.Sequence != entry.Sequence ||
                previous.CanonicalEnvelopeSha256 != record.CanonicalEnvelopeSha256 || previous.ReceiptId == Guid.Empty ||
                (entry.PriorReceiptId is { } promised && promised != previous.ReceiptId)))
            throw new OwnershipRefusedException("HISTORICAL_INGRESS_CONFLICT");
        if (previous is null && entry.PriorReceiptId is not null)
            throw new OwnershipRefusedException("HISTORICAL_PRIOR_RECEIPT_UNVERIFIED");

        var receipt = new HistoricalReceipt(Guid.NewGuid(), plan.CaseId, exportId, entry.RawId, entry.Sequence,
            previous is null ? "QUARANTINED" : "RECONCILED_EXISTING", previous?.ReceiptId);
        using var write = CaseCommand(transaction, actor, plan.CaseId, """
            INSERT INTO historical_receipt(tenant, facility, case_id, export_id, raw_id, assignment_id,
                generation, original_sequence, envelope_sha, receipt_id, prior_receipt_id, status)
            VALUES($tenant, $facility, $case, $export, $raw, $assignment,
                $generation, $sequence, $envelope, $receipt, $prior, $status)
            """);
        BindRecord(write, plan.Lane, entry);
        write.Parameters.AddWithValue("$export", Id(exportId));
        write.Parameters.AddWithValue("$envelope", entry.EnvelopeSha256);
        write.Parameters.AddWithValue("$receipt", Id(receipt.ReceiptId));
        write.Parameters.AddWithValue("$prior", receipt.PriorReceiptId is { } id ? Id(id) : DBNull.Value);
        write.Parameters.AddWithValue("$status", receipt.Status);
        write.ExecuteNonQuery();
        return receipt;
    }

    private static IReadOnlyList<HistoricalReceipt> ExistingExport(SqliteTransaction transaction, RecoveryActor actor,
        Guid caseId, Guid exportId)
    {
        using var query = CaseCommand(transaction, actor, caseId, """
            SELECT r.receipt_id, r.case_id, r.export_id, r.raw_id, r.original_sequence, r.status, r.prior_receipt_id
            FROM recovery_export_item AS item
            JOIN historical_receipt AS r ON item.tenant = r.tenant AND item.facility = r.facility AND item.raw_id = r.raw_id
            WHERE item.tenant = $tenant AND item.facility = $facility AND item.case_id = $case AND item.export_id = $export
            ORDER BY item.position
            """);
        query.Parameters.AddWithValue("$export", Id(exportId));
        using var rows = query.ExecuteReader();
        var receipts = new List<HistoricalReceipt>();
        while (rows.Read())
            receipts.Add(ReadReceipt(rows));
        return receipts;
    }

    private static HistoricalReceipt ReadReceipt(SqliteDataReader reader) =>
        new(Guid.Parse(reader.GetString(0)), Guid.Parse(reader.GetString(1)), Guid.Parse(reader.GetString(2)),
            Guid.Parse(reader.GetString(3)), reader.GetInt64(4), reader.GetString(5),
            reader.IsDBNull(6) ? null : Guid.Parse(reader.GetString(6)));

    private static RecoveryCase RequireApprovedCase(SqliteTransaction transaction, RecoveryActor actor,
        Guid caseId, DateTimeOffset now)
    {
        var current = ReadCase(transaction, actor, caseId);
        if (current is not { State: "APPROVED", ApprovalId: { }, Approver: { } } ||
            current.Plan.ImporterSubjectId != actor.SubjectId || !current.Plan.IsValid(now))
            throw new OwnershipRefusedException("RECOVERY_CASE_UNAVAILABLE");

        return current;
    }

    private static RecoveryCase? ReadCase(SqliteTransaction transaction, RecoveryActor actor, Guid caseId)
    {
        using var command = CaseCommand(transaction, actor, caseId, """
            SELECT plan, requester, state, version, approver, approval_id
            FROM recovery_case WHERE tenant = $tenant AND facility = $facility AND case_id = $case
            """);
        using var row = command.ExecuteReader();
        if (!row.Read())
            return null;

        var plan = JsonSerializer.Deserialize<RecoveryPlan>(row.GetFieldValue<byte[]>(0), WireJson.Options)
            ?? throw new OwnershipRefusedException("RECOVERY_CASE_INVALID");
        return new RecoveryCase(plan, Guid.Parse(row.GetString(1)), row.GetString(2), row.GetInt32(3),
            row.IsDBNull(4) ? null : Guid.Parse(row.GetString(4)), row.IsDBNull(5) ? null : Guid.Parse(row.GetString(5)));
    }

    private static void Audit(SqliteTransaction transaction, RecoveryActor actor, Guid caseId, string code, DateTimeOffset now)
    {
        using var command = CaseCommand(transaction, actor, caseId, """
            INSERT INTO recovery_activity(tenant, facility, case_id, event_id, actor_id, code, occurred_at)
            VALUES($tenant, $facility, $case, $event, $actor, $code, $now)
            """);
        command.Parameters.AddWithValue("$event", Id(Guid.NewGuid()));
        command.Parameters.AddWithValue("$code", code);
        command.Parameters.AddWithValue("$now", WireJson.Utc(now));
        command.ExecuteNonQuery();
    }

    private static SqliteCommand CaseCommand(SqliteTransaction transaction, RecoveryActor actor, Guid caseId, string sql)
    {
        var command = transaction.Connection!.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.Parameters.AddWithValue("$tenant", Id(actor.TenantId));
        command.Parameters.AddWithValue("$facility", Id(actor.FacilityId));
        command.Parameters.AddWithValue("$case", Id(caseId));
        command.Parameters.AddWithValue("$actor", Id(actor.SubjectId));
        return command;
    }

    private static void BindRecord(SqliteCommand command, HistoricalLane lane, HistoricalExportEntry entry)
    {
        command.Parameters.AddWithValue("$raw", Id(entry.RawId));
        command.Parameters.AddWithValue("$assignment", Id(lane.AssignmentId));
        command.Parameters.AddWithValue("$generation", lane.Generation);
        command.Parameters.AddWithValue("$sequence", entry.Sequence);
    }

    private static void RequireActor(RecoveryActor actor, RecoveryCapability capability)
    {
        if (actor.SubjectId == Guid.Empty || actor.TenantId == Guid.Empty || actor.FacilityId == Guid.Empty ||
            !actor.Capabilities.HasFlag(capability))
            throw new OwnershipRefusedException("RECOVERY_ROLE_REFUSED");
    }

    private static string Id(Guid value) => value.ToString("D");

    private sealed record RecoveryCase(RecoveryPlan Plan, Guid Requester, string State, int Version,
        Guid? Approver, Guid? ApprovalId);
}
