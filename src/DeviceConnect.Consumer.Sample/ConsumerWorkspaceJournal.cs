using System.Globalization;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Delivery.Core;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Consumer.Sample;

internal sealed record DirectWorkspaceOptions(Uri Origin, string OperatorCaPath, string OperatorCertificateSha256,
    string ContextId, int ContextVersion, string ExternalIdentifier, string ExpiresAtUtc)
{
    internal DateTimeOffset ExpiresAt => DateTimeOffset.ParseExact(ExpiresAtUtc, WireJson.UtcFormat,
        CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);

    internal bool IsValid(DateTimeOffset now) => Origin is { IsAbsoluteUri: true, Scheme: "https", IsLoopback: true,
        AbsolutePath: "/", UserInfo.Length: 0, Query.Length: 0, Fragment.Length: 0 } &&
        Origin.Host is "localhost" or "127.0.0.1" &&
        !string.IsNullOrWhiteSpace(OperatorCaPath) && WireJson.IsDigest(OperatorCertificateSha256) &&
        WireJson.IsId(ContextId) && ContextVersion > 0 && ExternalIdentifier is { Length: >= 6 and <= 64 } &&
        ExternalIdentifier.StartsWith("TEST-", StringComparison.Ordinal) &&
        ExternalIdentifier.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') &&
        WireJson.IsUtc(ExpiresAtUtc) && ExpiresAt <= now.AddHours(24);

    internal bool Matches(EligibleResultV1 result) =>
        result.Context.ContextId == ContextId && result.Context.ContextVersion == ContextVersion &&
        result.Context.Value == ExternalIdentifier;
}

internal sealed record DirectWorkspaceSnapshot(string EventId, EligibleResultV1 Result, string StagedAtUtc,
    string? ReceiptId, string? ReceiptState);

public sealed partial class ConsumerJournal
{
    internal ConsumerDisposition RecordIncoming(DirectEvent message, string eventDigest, string attemptId, byte[] eventBody, byte[]? bytes = null)
    {
        if (workspace is null)
            return Record(message, eventDigest, attemptId, bytes);
        if (workspace.ExpiresAt <= clock.GetUtcNow())
            return ConsumerDisposition.Conflict;

        using var connection = Open();
        using var tx = connection.BeginTransaction(deferred: false);
        using var previous = Command(connection, tx, "SELECT event_id,event_digest FROM workspace_staged WHERE id=1");
        using (var rows = previous.ExecuteReader())
        {
            if (rows.Read())
                return rows.GetString(0) == message.Id && rows.GetString(1) == eventDigest
                    ? ConsumerDisposition.TransportStaged : ConsumerDisposition.Conflict;
        }
        if (bytes is null)
            return ConsumerDisposition.RequiresRevision;
        if (WireJson.Sha256(eventBody) != eventDigest || DirectDelivery.ReadEvent(eventBody) != message ||
            !DirectDelivery.IsExactEligibleRevision(bytes, message.Data) ||
            JsonSerializer.Deserialize<EligibleResultV1>(bytes, WireJson.Options) is not { } result || !workspace.Matches(result))
            return ConsumerDisposition.Conflict;

        using var insert = Command(connection, tx, """
            INSERT INTO workspace_staged (id,event_id,event_digest,attempt_id,event_body,representation,representation_sha256,staged_at)
            VALUES (1,$event,$digest,$attempt,$body,$representation,$representation_hash,$staged)
            """, ("$event", message.Id), ("$digest", eventDigest), ("$attempt", attemptId),
            ("$body", eventBody),
            ("$representation", bytes), ("$representation_hash", WireJson.Sha256(bytes)), ("$staged", WireJson.Utc(clock.GetUtcNow())));
        insert.ExecuteNonQuery();
        tx.Commit();
        return ConsumerDisposition.TransportStaged;
    }

    internal bool SaveWorkspace(string eventId)
    {
        if (workspace is null || workspace.ExpiresAt <= clock.GetUtcNow() || !WireJson.IsId(eventId))
            return false;

        using var connection = Open();
        using var tx = connection.BeginTransaction(deferred: false);
        using var query = Command(connection, tx, """
            SELECT s.event_body,s.event_digest,s.attempt_id,s.representation,s.representation_sha256,r.receipt_id
            FROM workspace_staged s LEFT JOIN receipt_outbox r USING (event_id) WHERE s.event_id=$event
            """, ("$event", eventId));
        using var row = query.ExecuteReader();
        if (!row.Read())
            return false;
        if (!row.IsDBNull(5))
            return true;
        var original = (byte[])row[0];
        var message = DirectDelivery.ReadEvent(original);
        var digest = row.GetString(1);
        var attempt = row.GetString(2);
        var bytes = (byte[])row[3];
        var representationHash = row.GetString(4);
        row.Close();
        return message.Id == eventId && WireJson.Sha256(original) == digest && WireJson.Sha256(bytes) == representationHash &&
            JsonSerializer.Deserialize<EligibleResultV1>(bytes, WireJson.Options) is { } result && workspace.Matches(result) &&
            Record(connection, tx, message, digest, attempt, bytes) == ConsumerDisposition.Committed;
    }

    internal DirectWorkspaceSnapshot? ReadWorkspace()
    {
        if (workspace is null || workspace.ExpiresAt <= clock.GetUtcNow())
            return null;
        using var connection = Open();
        using var query = Command(connection, null, """
            SELECT s.event_id,s.representation,s.staged_at,r.receipt_id,r.state,s.representation_sha256
            FROM workspace_staged s LEFT JOIN receipt_outbox r USING (event_id) WHERE s.id=1
            """);
        using var rows = query.ExecuteReader();
        if (!rows.Read())
            return null;
        var bytes = (byte[])rows[1];
        if (WireJson.Sha256(bytes) != rows.GetString(5) ||
            JsonSerializer.Deserialize<EligibleResultV1>(bytes, WireJson.Options) is not { } result || !workspace.Matches(result))
            throw new InvalidDataException("Synthetic workspace evidence changed.");
        return new(rows.GetString(0), result, rows.GetString(2), rows.IsDBNull(3) ? null : rows.GetString(3),
            rows.IsDBNull(4) ? null : rows.GetString(4));
    }

    private void InitializeWorkspace(SqliteConnection connection, SqliteTransaction tx)
    {
        using var schema = Command(connection, tx, """
            CREATE TABLE IF NOT EXISTS consumer_mode (id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS workspace_staged (
                id INTEGER PRIMARY KEY CHECK(id=1), event_id TEXT NOT NULL UNIQUE,
                event_digest TEXT NOT NULL CHECK(length(event_digest)=64), attempt_id TEXT NOT NULL UNIQUE,
                event_body BLOB NOT NULL CHECK(length(event_body) BETWEEN 1 AND 8192),
                representation BLOB NOT NULL CHECK(length(representation) BETWEEN 1 AND 65536),
                representation_sha256 TEXT NOT NULL CHECK(length(representation_sha256)=64), staged_at TEXT NOT NULL
            );
            """);
        schema.ExecuteNonQuery();
        var binding = workspace is null ? "automatic-v1" : WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(workspace, WireJson.Options));
        using var read = Command(connection, tx, "SELECT binding FROM consumer_mode WHERE id=1");
        if (read.ExecuteScalar() is string old)
        {
            if (old != binding)
                throw new InvalidDataException("Synthetic consumer journal mode or scope differs.");
            return;
        }
        if (workspace is not null && workspace.ExpiresAt <= clock.GetUtcNow())
            throw new InvalidDataException("An expired operator grant cannot open a new synthetic workspace.");
        using var existing = Command(connection, tx, "SELECT EXISTS(SELECT 1 FROM inbox)");
        if (workspace is not null && (long)existing.ExecuteScalar()! != 0)
            throw new InvalidDataException("Use a new private journal for the synthetic receiving workspace.");
        using var insert = Command(connection, tx, "INSERT INTO consumer_mode VALUES (1,$binding)", ("$binding", binding));
        insert.ExecuteNonQuery();
    }
}
