using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Consumer.Sample;

public enum ConsumerDisposition
{
    RequiresRevision,
    Committed,
    Duplicate,
    Conflict,
    TransportStaged,
}

public sealed record ReceiptWork(ApplicationReceipt Receipt, byte[] Body, string Lease, int Attempt);

public sealed partial class ConsumerJournal
{
    private readonly string connectionString;
    private readonly TimeProvider clock;
    private readonly DirectWorkspaceOptions? workspace;

    public ConsumerJournal(string path, TimeProvider clock) : this(path, clock, null) { }

    internal ConsumerJournal(string path, TimeProvider clock, DirectWorkspaceOptions? workspace)
    {
        this.clock = clock;
        this.workspace = workspace;
        var pathFull = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(pathFull)!);
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = pathFull,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
            ForeignKeys = true,
            DefaultTimeout = 2,
        }.ToString();
        Initialize();
    }

    public ConsumerDisposition Record(
        DirectEvent message, string eventDigest, string attemptId, byte[]? representation = null)
    {
        if (workspace is not null)
            return ConsumerDisposition.Conflict;
        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: false);
        return Record(connection, transaction, message, eventDigest, attemptId, representation);
    }

    private ConsumerDisposition Record(SqliteConnection connection, SqliteTransaction transaction,
        DirectEvent message, string eventDigest, string attemptId, byte[]? representation)
    {
        using var attempt = Command(connection, transaction, """
            SELECT event_id FROM webhook_attempt WHERE attempt_id = $attempt
            """, ("$attempt", attemptId));
        var knownAttempt = attempt.ExecuteScalar() as string;
        if (knownAttempt is not null && knownAttempt != message.Id)
        {
            return ConsumerDisposition.Conflict;
        }

        using var inbox = Command(connection, transaction, "SELECT event_digest FROM inbox WHERE event_id = $event",
            ("$event", message.Id));
        if (inbox.ExecuteScalar() is string knownDigest)
        {
            if (knownDigest != eventDigest)
            {
                return ConsumerDisposition.Conflict;
            }

            RecordAttempt(connection, transaction, message.Id, attemptId);
            using var rearm = Command(connection, transaction, """
                UPDATE receipt_outbox SET state = 'PENDING', due_at_ms = $now
                WHERE event_id = $event AND state = 'SENT'
                """, ("$event", message.Id), ("$now", clock.GetUtcNow().ToUnixTimeMilliseconds()));
            rearm.ExecuteNonQuery();
            transaction.Commit();
            return ConsumerDisposition.Duplicate;
        }

        if (representation is null)
        {
            return ConsumerDisposition.RequiresRevision;
        }

        if (!DirectDelivery.IsExactEligibleRevision(representation, message.Data))
        {
            return ConsumerDisposition.Conflict;
        }

        using var latest = Command(connection, transaction, """
            SELECT MAX(revision) FROM result_revision WHERE result_id = $result
            """, ("$result", message.Data.ResultId));
        if (latest.ExecuteScalar() is long previous && previous >= message.Data.Revision)
        {
            return ConsumerDisposition.Conflict;
        }

        var committed = clock.GetUtcNow();
        var receipt = new ApplicationReceipt("1.0", message.Id, message.Data.ResultId, message.Data.Revision,
            Guid.NewGuid().ToString("D"), "APPLICATION_CONFIRMED", $"synthetic-commit-{Guid.NewGuid():D}", WireJson.Utc(committed));

        using var insert = Command(connection, transaction, """
            INSERT INTO result_revision (result_id, revision, representation, commit_ref, committed_at_utc)
            VALUES ($result, $revision, $representation, $commit, $committed);
            INSERT INTO inbox (event_id, event_digest, result_id, revision)
            VALUES ($event, $digest, $result, $revision);
            INSERT INTO receipt_outbox (event_id, receipt_id, receipt_body, due_at_ms)
            VALUES ($event, $receipt, $body, $now);
            """, ("$result", message.Data.ResultId), ("$revision", message.Data.Revision),
            ("$representation", representation), ("$commit", receipt.ExternalCommitRef), ("$committed", receipt.CommittedAtUtc),
            ("$event", message.Id), ("$digest", eventDigest), ("$receipt", receipt.ReceiptId),
            ("$body", JsonSerializer.SerializeToUtf8Bytes(receipt, WireJson.Options)),
            ("$now", committed.ToUnixTimeMilliseconds()));
        insert.ExecuteNonQuery();
        RecordAttempt(connection, transaction, message.Id, attemptId);
        transaction.Commit();
        return ConsumerDisposition.Committed;
    }

    public ReceiptWork? TakeReceipt()
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: false);
        var now = clock.GetUtcNow().ToUnixTimeMilliseconds();
        using var next = Command(connection, transaction, """
            SELECT event_id, receipt_body, attempt_count FROM receipt_outbox
            WHERE (state = 'PENDING' AND due_at_ms <= $now) OR (state = 'REPORTING' AND lease_expires_at_ms <= $now)
            ORDER BY due_at_ms, event_id LIMIT 1
            """, ("$now", now));
        using var reader = next.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        var eventId = reader.GetString(0);
        var body = (byte[])reader[1];
        var attemptCount = reader.GetInt32(2);
        reader.Close();

        var receipt = JsonSerializer.Deserialize<ApplicationReceipt>(body, WireJson.Options);
        if (receipt is null || receipt.EventId != eventId)
        {
            throw new InvalidDataException("A stored application receipt does not match its application record.");
        }

        var lease = Guid.NewGuid().ToString("D");
        using var claim = Command(connection, transaction, """
            UPDATE receipt_outbox SET state = 'REPORTING', lease = $lease, lease_expires_at_ms = $expires,
                attempt_count = MIN(attempt_count + 1, 2147483647)
            WHERE event_id = $event
            """, ("$lease", lease), ("$expires", now + 30_000), ("$event", eventId));
        claim.ExecuteNonQuery();
        transaction.Commit();
        return new ReceiptWork(receipt, body, lease, attemptCount < int.MaxValue ? attemptCount + 1 : attemptCount);
    }

    public bool FinishReceipt(ReceiptWork work, ReceiptReport report)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: false);
        var next = report.Confirmation ? "SENT" : report.PermanentRefusal ? "HELD" : "PENDING";
        var now = clock.GetUtcNow().ToUnixTimeMilliseconds();
        var jitter = Random.Shared.NextDouble() * Math.Min(60, 2 << Math.Min(5, work.Attempt - 1));
        var wait = Math.Clamp(Math.Max(jitter, report.RetryAfter?.TotalSeconds ?? 0), 0, 3600);
        using var update = Command(connection, transaction, """
            UPDATE receipt_outbox SET state = $state, lease = NULL, lease_expires_at_ms = NULL,
                due_at_ms = $due, last_issue = $issue
            WHERE event_id = $event AND state = 'REPORTING' AND lease = $lease AND lease_expires_at_ms > $now
            """, ("$state", next), ("$due", now + (long)(1000 * wait)), ("$issue", report.Issue),
            ("$event", work.Receipt.EventId), ("$lease", work.Lease), ("$now", now));
        var changed = update.ExecuteNonQuery() == 1;
        transaction.Commit();
        return changed;
    }

    private static void RecordAttempt(SqliteConnection connection, SqliteTransaction transaction, string eventId, string attemptId)
    {
        using var insert = Command(connection, transaction, """
            INSERT INTO webhook_attempt (attempt_id, event_id) VALUES ($attempt, $event)
            ON CONFLICT (attempt_id) DO NOTHING
            """, ("$attempt", attemptId), ("$event", eventId));
        insert.ExecuteNonQuery();
    }

    private void Initialize()
    {
        using var connection = Open();
        using var wal = Command(connection, null, "PRAGMA journal_mode = WAL;");
        if (!string.Equals(wal.ExecuteScalar() as string, "wal", StringComparison.OrdinalIgnoreCase))
        {
            throw new IOException("Consumer SQLite WAL mode is unavailable.");
        }

        using var transaction = connection.BeginTransaction(deferred: false);
        using var captureMode = Command(connection, transaction, """
            SELECT 1 FROM sqlite_schema WHERE type='table' AND name IN ('capture_mode','capture_inbox')
            """);
        if (captureMode.ExecuteScalar() is not null)
            throw new InvalidDataException("A direct V2 capture journal cannot open in V1 mode.");

        using var schema = Command(connection, transaction, """
            CREATE TABLE IF NOT EXISTS result_revision (
                result_id TEXT NOT NULL,
                revision INTEGER NOT NULL CHECK (revision >= 1),
                representation BLOB NOT NULL CHECK (length(representation) BETWEEN 1 AND 65536),
                commit_ref TEXT NOT NULL UNIQUE,
                committed_at_utc TEXT NOT NULL,
                PRIMARY KEY (result_id, revision)
            );
            CREATE TABLE IF NOT EXISTS inbox (
                event_id TEXT PRIMARY KEY,
                event_digest TEXT NOT NULL CHECK (length(event_digest) = 64),
                result_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                UNIQUE (result_id, revision),
                FOREIGN KEY (result_id, revision) REFERENCES result_revision
            );
            CREATE TABLE IF NOT EXISTS webhook_attempt (
                attempt_id TEXT PRIMARY KEY,
                event_id TEXT NOT NULL REFERENCES inbox
            );
            CREATE TABLE IF NOT EXISTS receipt_outbox (
                event_id TEXT PRIMARY KEY REFERENCES inbox,
                receipt_id TEXT NOT NULL UNIQUE,
                receipt_body BLOB NOT NULL CHECK (length(receipt_body) BETWEEN 1 AND 4096),
                due_at_ms INTEGER NOT NULL,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                state TEXT NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'REPORTING', 'SENT', 'HELD')),
                lease TEXT,
                lease_expires_at_ms INTEGER,
                last_issue TEXT,
                CHECK ((state = 'REPORTING') = (lease IS NOT NULL AND lease_expires_at_ms IS NOT NULL))
            );
            CREATE INDEX IF NOT EXISTS pending_receipt ON receipt_outbox (state, due_at_ms);
            """);
        schema.ExecuteNonQuery();
        InitializeWorkspace(connection, transaction);
        transaction.Commit();
    }

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(connectionString);
        try
        {
            connection.Open();
            using var durableWrites = Command(connection, null, "PRAGMA synchronous = FULL;");
            durableWrites.ExecuteNonQuery();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private static SqliteCommand Command(
        SqliteConnection connection, SqliteTransaction? transaction, string query,
        params (string Name, object? Value)[] bindings)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = query;
        foreach (var (name, value) in bindings)
        {
            command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        }

        return command;
    }
}

public sealed record ReceiptReport(bool Confirmation, bool PermanentRefusal, string? Issue = null, TimeSpan? RetryAfter = null);
