using System.Security.Cryptography;
using System.Text;
using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Relay.Core;

public sealed partial class RelayInbox
{
    public static RelayPendingInspection InspectPending(string path, RelayRouteBinding binding, byte[] protectedKey,
        string afterCursor = "0")
    {
        const int pageSize = 50;
        ArgumentNullException.ThrowIfNull(binding);
        if (!binding.IsValid() || protectedKey is not { Length: 32 } || !RelayWire.Cursor(afterCursor, out var after))
            throw new ArgumentException("An exact relay binding, protected key and canonical cursor are required.");
        using var db = OpenReadOnlyJournal(path);
        using var tx = db.BeginTransaction(deferred: true);
        VerifyJournalScope(db, tx, binding, protectedKey);

        var journalCursor = ReadHead(db, tx);
        if (after > journalCursor)
            throw new InvalidDataException("The inspection cursor is beyond the journal head.");
        using var query = Command(db, tx, """
            SELECT cursor,event_id,result_id,revision,representation_digest,handoff_id,attempt_id,state,
                cloud_handoff IS NOT NULL,
                state IN ($confirmed,$rejected) AND application_notification IS NULL,
                application_receipt_id,application_digest
            FROM relay_inbox_event
            WHERE cursor > $after
                AND (state NOT IN ($confirmed,$rejected) OR application_notification IS NULL)
            ORDER BY cursor LIMIT $limit
            """, ("$after", after), ("$confirmed", RelayEventState.ApplicationConfirmed),
            ("$rejected", RelayEventState.ApplicationRejected), ("$limit", pageSize + 1));
        using var row = query.ExecuteReader();
        var items = new List<RelayPendingDelivery>(pageSize);
        while (items.Count < pageSize && row.Read())
        {
            var digest = row.GetString(4);
            var state = (RelayEventState)row.GetInt32(7);
            var receiptDigest = row.IsDBNull(11) ? null : row.GetString(11);
            if (!WireJson.IsDigest(digest) || !Enum.IsDefined(state) ||
                (receiptDigest is not null && !WireJson.IsDigest(receiptDigest)))
                throw new InvalidDataException("The relay journal contains invalid delivery metadata.");
            items.Add(new(RelayWire.Cursor(row.GetInt64(0)), Guid.ParseExact(row.GetString(1), "D"),
                Guid.ParseExact(row.GetString(2), "D"), row.GetInt32(3), digest, Guid.ParseExact(row.GetString(5), "D"),
                row.IsDBNull(6) ? null : Guid.ParseExact(row.GetString(6), "D"), state, row.GetBoolean(8), row.GetBoolean(9),
                row.IsDBNull(10) ? null : Guid.ParseExact(row.GetString(10), "D"), receiptDigest));
        }
        return new("2.0", binding, RelayWire.Cursor(journalCursor), items.ToArray(),
            items.Count == 0 ? afterCursor : items[^1].Cursor, items.Count == pageSize && row.Read());
    }
    private static SqliteConnection OpenReadOnlyJournal(string path)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException("The relay journal is unavailable.");

        var db = new SqliteConnection(JournalConnection(path, SqliteOpenMode.ReadOnly));
        try
        {
            db.Open();
            return db;
        }
        catch
        {
            db.Dispose();
            throw;
        }
    }

    private static string JournalConnection(string path, SqliteOpenMode mode) => new SqliteConnectionStringBuilder
    {
        DataSource = Path.GetFullPath(path), Mode = mode, Pooling = false, DefaultTimeout = 2
    }.ToString();

    private static void VerifyJournalScope(SqliteConnection db, SqliteTransaction? tx,
        RelayRouteBinding binding, byte[] protectedKey)
    {
        var scopeBytes = Encoding.UTF8.GetBytes(BindingTextFor(binding));
        var key = DeriveIdentityKey(protectedKey, SHA256.HashData(scopeBytes));
        try
        {
            using var scope = Command(db, tx, "SELECT scope_proof FROM relay_inbox_state WHERE id=1");
            if (scope.ExecuteScalar() is not byte[] proof ||
                !CryptographicOperations.FixedTimeEquals(proof, HMACSHA256.HashData(key, scopeBytes)))
                throw new CryptographicException("The relay journal does not belong to this route or key.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

}
