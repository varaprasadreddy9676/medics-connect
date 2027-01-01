using System.Text.Json;
using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Edge.Ownership;

public sealed record OwnershipLedgerEntry(OwnershipScope Scope, Guid AssignmentId, long Generation,
    string GrantSha256, long TrustEpoch, DateTimeOffset WallHighWaterUtc, DateTimeOffset TrustedHighWaterUtc);

public sealed record OwnershipCertificateRotation(string PriorSha256, string CurrentSha256);

public sealed class OwnershipLedger
{
    private readonly string connectionString;
    private readonly IOwnershipCheckpointAnchor anchor;
    private readonly OwnershipCertificateRotation? certificateRotation;

    public OwnershipLedger(string databasePath, IOwnershipCheckpointAnchor anchor, OwnershipCertificateRotation? certificateRotation = null)
    {
        if (!Path.IsPathFullyQualified(databasePath))
            throw new ArgumentException("An absolute protected ownership database path is required.", nameof(databasePath));

        this.anchor = anchor;
        this.certificateRotation = certificateRotation;
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
            DefaultTimeout = 5
        }.ToString();
    }

    public void Record(OwnershipLedgerEntry incoming)
    {
        using var connection = OwnershipSqlite.Open(connectionString);

        using var transaction = connection.BeginTransaction(deferred: false);
        using (var create = connection.CreateCommand())
        {
            create.Transaction = transaction;
            create.CommandText = """
                CREATE TABLE IF NOT EXISTS ownership_checkpoint (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    revision INTEGER NOT NULL CHECK (revision > 0),
                    state BLOB NOT NULL CHECK (length(state) BETWEEN 1 AND 4096)
                )
                """;
            create.ExecuteNonQuery();
        }

        var (checkpoint, prior) = Read(transaction);
        var authority = Reconcile(checkpoint);
        ValidateTransition(checkpoint, prior, incoming);
        if (prior == incoming)
        {
            transaction.Commit();
            return;
        }

        var bytes = JsonSerializer.SerializeToUtf8Bytes(incoming, WireJson.Options);
        var next = new OwnershipCheckpoint(checkpoint.Revision + 1, WireJson.Sha256(bytes));
        var prepared = new OwnershipAnchorState(checkpoint, next);
        using (var write = connection.CreateCommand())
        {
            write.Transaction = transaction;
            write.CommandText = """
                INSERT INTO ownership_checkpoint(singleton, revision, state) VALUES (1, $revision, $state)
                ON CONFLICT(singleton) DO UPDATE SET revision = excluded.revision, state = excluded.state
                """;
            write.Parameters.AddWithValue("$revision", next.Revision);
            write.Parameters.AddWithValue("$state", bytes);
            write.ExecuteNonQuery();
        }

        anchor.CompareExchange(authority, prepared);
        transaction.Commit();
        anchor.CompareExchange(prepared, new OwnershipAnchorState(next, null));
    }

    internal void VerifyReplacement(OwnershipLedgerEntry incoming)
    {
        using var connection = OwnershipSqlite.OpenReadOnly(connectionString);
        using var transaction = connection.BeginTransaction(deferred: true);
        var (checkpoint, prior) = Read(transaction);
        var authority = anchor.Read();
        if (!authority.IsValid() || (authority.Committed != checkpoint && authority.Pending != checkpoint))
            throw new OwnershipRefusedException("OWNERSHIP_CHECKPOINT_ROLLBACK");
        if (prior is null || !AllowsCertificateRotation(prior, incoming))
            throw new OwnershipRefusedException("OWNERSHIP_GENERATION_ROLLBACK");
        ValidateTransition(checkpoint, prior, incoming);
    }

    private void ValidateTransition(OwnershipCheckpoint checkpoint, OwnershipLedgerEntry? prior, OwnershipLedgerEntry incoming)
    {
        if (!incoming.Scope.IsValid() || incoming.AssignmentId == Guid.Empty || incoming.Generation < 1 ||
            !WireJson.IsDigest(incoming.GrantSha256) || incoming.TrustEpoch < 1 ||
            incoming.WallHighWaterUtc.Offset != TimeSpan.Zero || incoming.TrustedHighWaterUtc.Offset != TimeSpan.Zero)
            throw new OwnershipRefusedException("OWNERSHIP_STATE_INVALID");

        if (prior is not null)
        {
            if ((incoming.Scope != prior.Scope && !AllowsCertificateRotation(prior, incoming)) || incoming.Generation < prior.Generation ||
                incoming.TrustEpoch < prior.TrustEpoch ||
                (incoming.Generation == prior.Generation &&
                    (incoming.GrantSha256 != prior.GrantSha256 || incoming.AssignmentId != prior.AssignmentId)))
                throw new OwnershipRefusedException("OWNERSHIP_GENERATION_ROLLBACK");

            if (incoming.WallHighWaterUtc < prior.WallHighWaterUtc ||
                incoming.TrustedHighWaterUtc < prior.TrustedHighWaterUtc)
                throw new OwnershipRefusedException("OWNERSHIP_CLOCK_ROLLBACK");
        }

        if (checkpoint.Revision == long.MaxValue && prior != incoming)
            throw new OwnershipRefusedException("OWNERSHIP_CHECKPOINT_EXHAUSTED");
    }

    private bool AllowsCertificateRotation(OwnershipLedgerEntry prior, OwnershipLedgerEntry incoming) =>
        certificateRotation is { } rotation &&
        rotation.PriorSha256 == prior.Scope.GatewayCertificateSha256 &&
        rotation.CurrentSha256 == incoming.Scope.GatewayCertificateSha256 &&
        incoming.Scope == prior.Scope with { GatewayCertificateSha256 = rotation.CurrentSha256 } &&
        incoming.AssignmentId == prior.AssignmentId && incoming.Generation > prior.Generation &&
        incoming.TrustEpoch > prior.TrustEpoch && incoming.GrantSha256 != prior.GrantSha256;

    private OwnershipAnchorState Reconcile(OwnershipCheckpoint actual)
    {
        var state = anchor.Read();
        if (!state.IsValid() || (state.Committed != actual && state.Pending != actual))
            throw new OwnershipRefusedException("OWNERSHIP_CHECKPOINT_ROLLBACK");

        if (state.Pending is null)
            return state;

        var recovered = new OwnershipAnchorState(actual, null);
        anchor.CompareExchange(state, recovered);
        return recovered;
    }

    private static (OwnershipCheckpoint, OwnershipLedgerEntry?) Read(SqliteTransaction transaction)
    {
        using var command = transaction.Connection!.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT revision, state FROM ownership_checkpoint WHERE singleton = 1";
        using var reader = command.ExecuteReader();
        if (!reader.Read())
            return (OwnershipCheckpoint.Empty, null);

        var revision = reader.GetInt64(0);
        var bytes = reader.GetFieldValue<byte[]>(1);
        try
        {
            var record = JsonSerializer.Deserialize<OwnershipLedgerEntry>(bytes, WireJson.Options)
                ?? throw new OwnershipRefusedException("OWNERSHIP_STATE_INVALID");
            return (new OwnershipCheckpoint(revision, WireJson.Sha256(bytes)), record);
        }
        catch (JsonException)
        {
            throw new OwnershipRefusedException("OWNERSHIP_STATE_INVALID");
        }
    }
}
