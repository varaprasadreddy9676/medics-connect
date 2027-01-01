namespace DeviceConnect.Consumer.Sample;

using System.Text.Json;
using System.Security.Cryptography.X509Certificates;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;
using Microsoft.Data.Sqlite;

internal enum DirectCaptureStageDisposition { Staged, ExactReplay, Conflict }

internal sealed record DirectCaptureWorkspaceSnapshot(Guid EventId, CanonicalCaptureV2 Result, string StagedAtUtc,
    string? ReceiptId, string? ReceiptState, bool Rejected);

internal sealed record DirectCaptureReceiptWork(Guid EventId, Guid AttemptId, Guid ReceiptId,
    byte[] Proof, string Lease, int Attempt);

internal sealed partial class DirectCaptureJournal
{
    private readonly string connectionString;
    private readonly AudienceWebhookScopeV2 scope;
    private readonly X509Certificate2 signer;
    private readonly TimeProvider clock;

    internal DirectCaptureJournal(string path, AudienceWebhookScopeV2 scope, X509Certificate2 applicationSigner,
        TimeProvider clock)
    {
        if (scope.TenantId == Guid.Empty || scope.FacilityId == Guid.Empty || scope.RouteId == Guid.Empty ||
            scope.DestinationId == Guid.Empty || !applicationSigner.HasPrivateKey)
            throw new InvalidDataException("The private direct capture journal binding is invalid.");
        this.scope = scope;
        signer = applicationSigner;
        this.clock = clock;
        var fullPath = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = fullPath, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false,
            ForeignKeys = true, DefaultTimeout = 2,
        }.ToString();
        Initialize();
    }

    internal DirectCaptureStageDisposition Stage(byte[] exactEvent, byte[] exactRepresentation, Guid attemptId)
    {
        if (attemptId == Guid.Empty || !TryReadEvent(exactEvent, exactRepresentation, out var message))
            return DirectCaptureStageDisposition.Conflict;
        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: false);
        var eventId = message.EventId.ToString("D");
        var attempt = attemptId.ToString("D");
        using var prior = Command(connection, transaction, """
            SELECT i.event_body,r.representation FROM capture_inbox i
            JOIN capture_revision r USING(result_id,revision) WHERE i.event_id=$event
            """, ("$event", eventId));
        using (var row = prior.ExecuteReader())
        {
            if (row.Read())
            {
                var same = ((byte[])row[0]).AsSpan().SequenceEqual(exactEvent) &&
                    ((byte[])row[1]).AsSpan().SequenceEqual(exactRepresentation);
                row.Close();
                if (!same) return DirectCaptureStageDisposition.Conflict;
                using var addAttempt = Command(connection, transaction, """
                    INSERT INTO capture_attempt (attempt_id,event_id) VALUES ($attempt,$event) ON CONFLICT(attempt_id) DO NOTHING
                    """, ("$attempt", attempt), ("$event", eventId));
                addAttempt.ExecuteNonQuery();
                using var replay = Command(connection, transaction,
                    "SELECT event_id FROM capture_attempt WHERE attempt_id=$attempt", ("$attempt", attempt));
                if (!string.Equals(replay.ExecuteScalar() as string, eventId, StringComparison.Ordinal))
                    return DirectCaptureStageDisposition.Conflict;
                transaction.Commit();
                return DirectCaptureStageDisposition.ExactReplay;
            }
        }
        using var attemptConflict = Command(connection, transaction,
            "SELECT event_id FROM capture_attempt WHERE attempt_id=$attempt", ("$attempt", attempt));
        if (attemptConflict.ExecuteScalar() is not null) return DirectCaptureStageDisposition.Conflict;
        using var revisionConflict = Command(connection, transaction, """
            SELECT event_id FROM capture_inbox WHERE result_id=$result AND revision=$revision
            """, ("$result", message.ResultId.ToString("D")), ("$revision", message.Revision));
        if (revisionConflict.ExecuteScalar() is not null) return DirectCaptureStageDisposition.Conflict;

        var eventDigest = WireJson.Sha256(exactEvent);
        var representationDigest = WireJson.Sha256(exactRepresentation);
        using var insert = Command(connection, transaction, """
            INSERT INTO capture_revision (result_id,revision,representation,representation_sha256)
            VALUES ($result,$revision,$representation,$digest);
            INSERT INTO capture_inbox (event_id,event_body,event_sha256,result_id,revision,representation_sha256,
                first_attempt_id,staged_at_utc)
            VALUES ($event,$body,$event_digest,$result,$revision,$digest,$attempt,$staged);
            INSERT INTO capture_attempt (attempt_id,event_id) VALUES ($attempt,$event);
            """, ("$result", message.ResultId.ToString("D")), ("$revision", message.Revision),
            ("$representation", exactRepresentation), ("$digest", representationDigest),
            ("$event", eventId), ("$body", exactEvent), ("$event_digest", eventDigest),
            ("$attempt", attempt), ("$staged", WireJson.Utc(clock.GetUtcNow())));
        insert.ExecuteNonQuery();
        transaction.Commit();
        return DirectCaptureStageDisposition.Staged;
    }
    internal DirectCaptureWorkspaceSnapshot? ReadWorkspace(string? eventId = null)
    {
        if (eventId is not null && !WireJson.IsId(eventId)) return null;
        using var connection = Open();
        using var query = Command(connection, null, """
            SELECT i.event_id,r.representation,r.representation_sha256,i.representation_sha256,i.staged_at_utc,
                p.receipt_id,p.state, x.event_id IS NOT NULL FROM capture_inbox i JOIN capture_revision r USING(result_id,revision)
            LEFT JOIN capture_receipt_outbox p USING(event_id)
            LEFT JOIN capture_rejection x USING(event_id)
            WHERE ($event IS NOT NULL AND i.event_id=$event) OR ($event IS NULL AND i.event_id=(
                SELECT event_id FROM capture_inbox ORDER BY CASE WHEN EXISTS
                    (SELECT 1 FROM capture_receipt_outbox a WHERE a.event_id=capture_inbox.event_id) THEN 1 ELSE 0 END,
                    CASE WHEN EXISTS (SELECT 1 FROM capture_receipt_outbox a WHERE a.event_id=capture_inbox.event_id)
                        THEN staged_at_utc END DESC, staged_at_utc LIMIT 1))
            """, ("$event", eventId));
        using var row = query.ExecuteReader();
        if (!row.Read()) return null;
        var bytes = (byte[])row[1];
        if (WireJson.Sha256(bytes) != row.GetString(2) || row.GetString(2) != row.GetString(3) ||
            JsonSerializer.Deserialize<CanonicalCaptureV2>(bytes, WireJson.Options) is not { } result)
            throw new InvalidDataException("Stored direct capture evidence failed digest validation.");
        return new(Guid.ParseExact(row.GetString(0), "D"), result, row.GetString(4),
            row.IsDBNull(5) ? null : row.GetString(5), row.IsDBNull(6) ? null : row.GetString(6), row.GetBoolean(7));
    }

    internal bool Save(string eventId) => RecordOutcome(eventId, rejected: false);

    internal bool Reject(string eventId) => RecordOutcome(eventId, rejected: true);

    private bool RecordOutcome(string eventId, bool rejected)
    {
        if (!WireJson.IsId(eventId)) return false;
        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: false);
        using var query = Command(connection, transaction, """
            SELECT i.event_body,i.event_sha256,i.representation_sha256,i.first_attempt_id,
                r.result_id,r.revision,r.representation FROM capture_inbox i
            JOIN capture_revision r USING(result_id,revision) WHERE i.event_id=$event
            """, ("$event", eventId));
        using var row = query.ExecuteReader();
        if (!row.Read()) return false;
        var eventBytes = (byte[])row[0];
        var eventDigest = row.GetString(1);
        var representationDigest = row.GetString(2);
        var attemptId = Guid.ParseExact(row.GetString(3), "D");
        var resultId = Guid.ParseExact(row.GetString(4), "D");
        var revision = row.GetInt32(5);
        var representation = (byte[])row[6];
        row.Close();
        if (WireJson.Sha256(eventBytes) != eventDigest || WireJson.Sha256(representation) != representationDigest ||
            !TryReadEvent(eventBytes, representation, out var message) || message.EventId.ToString("D") != eventId ||
            message.ResultId != resultId || message.Revision != revision)
            return false;
        using var prior = Command(connection, transaction, """
            SELECT x.event_id IS NOT NULL FROM capture_receipt_outbox p
            LEFT JOIN capture_rejection x USING(event_id) WHERE p.event_id=$event
            """, ("$event", eventId));
        if (prior.ExecuteScalar() is long previousRejection)
        {
            transaction.Commit();
            return rejected == (previousRejection != 0);
        }
        var receiptId = Guid.NewGuid();
        var commitId = rejected ? (Guid?)null : Guid.NewGuid();
        var rejectionCode = rejected ? "TARGET_REJECTED" : null;
        var observed = WireJson.Utc(clock.GetUtcNow());
        var proof = DirectCaptureReceiptProof.Sign(new DirectCaptureReceiptV2("2.0",
            rejected ? DirectCaptureReceiptV2.ApplicationRejected : DirectCaptureReceiptV2.ApplicationConfirmed,
            scope.TenantId, scope.FacilityId, scope.RouteId,
            scope.DestinationId, message.EventId, resultId, revision, representationDigest, attemptId,
            receiptId, commitId, observed, rejectionCode), signer);
        using var outcome = rejected
            ? Command(connection, transaction, """
                INSERT INTO capture_rejection(event_id,receipt_id,rejection_code,observed_at_utc)
                    VALUES($event,$receipt,$reason,$observed)
                """, ("$event", eventId), ("$receipt", receiptId.ToString("D")), ("$reason", rejectionCode),
                ("$observed", observed))
            : Command(connection, transaction, """
                INSERT INTO capture_application(event_id,result_id,revision,representation_sha256,external_commit_id,
                    receipt_id,observed_at_utc) VALUES($event,$result,$revision,$digest,$commit,$receipt,$observed)
                """, ("$event", eventId), ("$result", resultId.ToString("D")), ("$revision", revision),
                ("$digest", representationDigest), ("$commit", commitId?.ToString("D")),
                ("$receipt", receiptId.ToString("D")), ("$observed", observed));
        outcome.ExecuteNonQuery();
        using var save = Command(connection, transaction, """
            INSERT INTO capture_receipt_outbox(event_id,attempt_id,receipt_id,exact_proof,state,due_at_ms)
                VALUES($event,$attempt,$receipt,$proof,'PENDING',$now);
            """, ("$event", eventId), ("$receipt", receiptId.ToString("D")), ("$attempt", attemptId.ToString("D")),
            ("$proof", proof), ("$now", clock.GetUtcNow().ToUnixTimeMilliseconds()));
        save.ExecuteNonQuery();
        transaction.Commit();
        return true;
    }

    private bool TryReadEvent(byte[] bytes, byte[] representation, out CanonicalCaptureEventV2 message)
    {
        message = null!;
        try
        {
            if (bytes is not { Length: > 0 and <= DirectDelivery.MaxEventBytes } ||
                JsonSerializer.Deserialize<CanonicalCaptureEventV2>(bytes, WireJson.Options) is not { } parsed ||
                !parsed.IsEligibleFor(scope.DestinationId) || !WireJson.IsLaneInteger(parsed.Cursor) ||
                parsed.ReadEligibleRepresentation(representation) is null) return false;
            message = parsed;
            return true;
        }
        catch (JsonException) { return false; }
    }

    private void Initialize()
    {
        using var connection = Open();
        using var wal = Command(connection, null, "PRAGMA journal_mode=WAL;");
        if (!string.Equals(wal.ExecuteScalar() as string, "wal", StringComparison.OrdinalIgnoreCase))
            throw new IOException("Direct capture journal WAL mode is unavailable.");
        using var transaction = connection.BeginTransaction(deferred: false);
        using var legacy = Command(connection, transaction, """
            SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table'
                AND name IN ('inbox','result_revision','consumer_mode'))
            """);
        if ((long)legacy.ExecuteScalar()! != 0)
            throw new InvalidDataException("A separate private V2 capture journal is required.");
        using var schema = Command(connection, transaction, """
            CREATE TABLE IF NOT EXISTS capture_mode(id INTEGER PRIMARY KEY CHECK(id=1),binding TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS capture_revision(result_id TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>0),
                representation BLOB NOT NULL CHECK(length(representation) BETWEEN 1 AND 65536),
                representation_sha256 TEXT NOT NULL CHECK(length(representation_sha256)=64),PRIMARY KEY(result_id,revision));
            CREATE TABLE IF NOT EXISTS capture_inbox(event_id TEXT PRIMARY KEY,
                event_body BLOB NOT NULL CHECK(length(event_body) BETWEEN 1 AND 8192),
                event_sha256 TEXT NOT NULL CHECK(length(event_sha256)=64),result_id TEXT NOT NULL,revision INTEGER NOT NULL,
                representation_sha256 TEXT NOT NULL CHECK(length(representation_sha256)=64),first_attempt_id TEXT NOT NULL,
                staged_at_utc TEXT NOT NULL,FOREIGN KEY(result_id,revision) REFERENCES capture_revision);
            CREATE TABLE IF NOT EXISTS capture_attempt(attempt_id TEXT PRIMARY KEY,event_id TEXT NOT NULL REFERENCES capture_inbox);
            CREATE TABLE IF NOT EXISTS capture_application(event_id TEXT PRIMARY KEY REFERENCES capture_inbox,result_id TEXT NOT NULL,
                revision INTEGER NOT NULL,representation_sha256 TEXT NOT NULL,external_commit_id TEXT NOT NULL UNIQUE,
                receipt_id TEXT NOT NULL UNIQUE,observed_at_utc TEXT NOT NULL,FOREIGN KEY(result_id,revision) REFERENCES capture_revision);
            CREATE TABLE IF NOT EXISTS capture_rejection(event_id TEXT PRIMARY KEY REFERENCES capture_inbox,
                receipt_id TEXT NOT NULL UNIQUE,rejection_code TEXT NOT NULL CHECK(rejection_code='TARGET_REJECTED'),
                observed_at_utc TEXT NOT NULL);
            """);
        schema.ExecuteNonQuery();
        InitializeOutbox(connection, transaction);
        var binding = scope.TenantId.ToString("D") + "|" + scope.FacilityId.ToString("D") + "|" +
            scope.RouteId.ToString("D") + "|" + scope.DestinationId.ToString("D") + "|" + WireJson.Sha256(signer.RawData);
        using var stored = Command(connection, transaction, "SELECT binding FROM capture_mode WHERE id=1");
        if (stored.ExecuteScalar() is string previous)
        {
            if (previous != binding) throw new InvalidDataException("The direct capture journal route or signer differs.");
        }
        else
        {
            using var add = Command(connection, transaction, "INSERT INTO capture_mode VALUES(1,$binding)", ("$binding", binding));
            add.ExecuteNonQuery();
        }
        transaction.Commit();
    }

    private static void InitializeOutbox(SqliteConnection connection, SqliteTransaction transaction)
    {
        using var parent = Command(connection, transaction, """
            SELECT "table" FROM pragma_foreign_key_list('capture_receipt_outbox') WHERE "from"='event_id'
            """);
        var existingParent = parent.ExecuteScalar() as string;
        if (existingParent is not (null or "capture_application" or "capture_inbox"))
            throw new InvalidDataException("Unexpected direct receipt outbox parent.");
        if (existingParent == "capture_application")
        {
            using var rename = Command(connection, transaction,
                "ALTER TABLE capture_receipt_outbox RENAME TO capture_receipt_outbox_old");
            rename.ExecuteNonQuery();
        }

        using var outbox = Command(connection, transaction, """
            CREATE TABLE IF NOT EXISTS capture_receipt_outbox(event_id TEXT PRIMARY KEY REFERENCES capture_inbox,
                attempt_id TEXT NOT NULL,receipt_id TEXT NOT NULL UNIQUE,exact_proof BLOB NOT NULL
                    CHECK(length(exact_proof) BETWEEN 1 AND 8192),state TEXT NOT NULL DEFAULT 'PENDING'
                    CHECK(state IN ('PENDING','REPORTING','SENT','HELD')),due_at_ms INTEGER NOT NULL,
                attempt_count INTEGER NOT NULL DEFAULT 0,lease TEXT,lease_expires_at_ms INTEGER,last_issue TEXT,
                cloud_acceptance_id TEXT,cloud_acceptance_at_utc TEXT,
                CHECK((state='REPORTING')=(lease IS NOT NULL AND lease_expires_at_ms IS NOT NULL)));
            """);
        outbox.ExecuteNonQuery();
        if (existingParent == "capture_application")
        {
            using var copy = Command(connection, transaction, """
                INSERT INTO capture_receipt_outbox(event_id,attempt_id,receipt_id,exact_proof,state,due_at_ms,
                    attempt_count,lease,lease_expires_at_ms,last_issue,cloud_acceptance_id,cloud_acceptance_at_utc)
                SELECT event_id,attempt_id,receipt_id,exact_proof,state,due_at_ms,
                    attempt_count,lease,lease_expires_at_ms,last_issue,cloud_acceptance_id,cloud_acceptance_at_utc
                FROM capture_receipt_outbox_old;
                DROP TABLE capture_receipt_outbox_old;
                """);
            copy.ExecuteNonQuery();
        }
        using var integrity = Command(connection, transaction, """
            CREATE INDEX IF NOT EXISTS capture_pending_receipt ON capture_receipt_outbox(state,due_at_ms);
            CREATE TRIGGER IF NOT EXISTS capture_receipt_has_outcome BEFORE INSERT ON capture_receipt_outbox
            WHEN (SELECT count(*) FROM (
                SELECT receipt_id FROM capture_application WHERE event_id=NEW.event_id
                UNION ALL
                SELECT receipt_id FROM capture_rejection WHERE event_id=NEW.event_id
            ))<>1 OR NOT EXISTS (
                SELECT 1 FROM capture_application WHERE event_id=NEW.event_id AND receipt_id=NEW.receipt_id
                UNION ALL
                SELECT 1 FROM capture_rejection WHERE event_id=NEW.event_id AND receipt_id=NEW.receipt_id
            )
            BEGIN SELECT RAISE(ABORT,'Direct receipt requires one exact application outcome'); END;
            """);
        integrity.ExecuteNonQuery();
    }

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(connectionString);
        try
        {
            connection.Open();
            using var durable = Command(connection, null, "PRAGMA synchronous=FULL;");
            durable.ExecuteNonQuery();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private static SqliteCommand Command(SqliteConnection connection, SqliteTransaction? transaction, string sql,
        params (string Name, object? Value)[] values)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (name, value) in values) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return command;
    }
}
