using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Relay.Core;

public sealed partial class RelayInbox : IDisposable
{
    private const int Format = 1;
    private const int NonceBytes = 12;
    private const int TagBytes = 16;
    private const int RowOverhead = 768;
    private const int ApplicationReserveBytes = 16_384;
    private readonly string connectionString;
    private readonly string volume;
    private readonly string bindingText;
    private readonly byte[] encryptionKey;
    private readonly byte[] identityKey;
    private readonly long maximumBytes;
    private readonly long minimumFreeBytes;
    private readonly TimeProvider clock;
    private readonly IRelayApplicationEvidenceVerifier verifier;
    private bool disposed;

    public RelayInbox(string path, RelayRouteBinding binding, byte[] protectedKey, TimeProvider clock,
        IRelayApplicationEvidenceVerifier verifier, long maximumBytes = 104_857_600, long minimumFreeBytes = 67_108_864)
    {
        ArgumentNullException.ThrowIfNull(binding);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(verifier);
        if (!binding.IsValid() || protectedKey is not { Length: 32 } || maximumBytes <= 0 || minimumFreeBytes < 0)
            throw new ArgumentException("The relay requires an exact authorized route, key and storage bounds.");

        Binding = binding;
        this.clock = clock;
        this.verifier = verifier;
        this.maximumBytes = maximumBytes;
        this.minimumFreeBytes = minimumFreeBytes;
        var fullPath = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
        volume = OperatingSystem.IsWindows() ? Path.GetPathRoot(fullPath)! : Path.GetDirectoryName(fullPath)!;
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = fullPath, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false, ForeignKeys = true, DefaultTimeout = 2,
        }.ToString();
        bindingText = BindingTextFor(binding);
        var salt = SHA256.HashData(Encoding.UTF8.GetBytes(bindingText));
        encryptionKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, protectedKey, 32, salt, "dc-relay-inbox-record"u8.ToArray());
        identityKey = DeriveIdentityKey(protectedKey, salt);
        try
        {
            Initialize();
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public RelayRouteBinding Binding { get; }

    private static string BindingTextFor(RelayRouteBinding binding) => FormattableString.Invariant(
        $"dc-relay-inbox-v1|{binding.TenantId:D}|{binding.FacilityId:D}|{binding.RelayId:D}|{binding.RouteId:D}|{binding.DestinationId:D}|{binding.Version}");

    private static byte[] DeriveIdentityKey(byte[] protectedKey, byte[] salt) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, protectedKey, 32, salt, "dc-relay-inbox-identity"u8.ToArray());

    private void Initialize()
    {
        using var db = Open();
        using var wal = Command(db, null, "PRAGMA journal_mode=WAL");
        if (!string.Equals((string?)wal.ExecuteScalar(), "wal", StringComparison.OrdinalIgnoreCase))
            throw new IOException("The relay requires durable SQLite WAL.");

        using var tx = db.BeginTransaction(deferred: false);
        using var schema = Command(db, tx, """
            CREATE TABLE IF NOT EXISTS relay_inbox_state (
                id INTEGER PRIMARY KEY CHECK (id=1), scope_proof BLOB NOT NULL, last_cursor INTEGER NOT NULL,
                reserved_bytes INTEGER NOT NULL CHECK (reserved_bytes>=0)
            );
            CREATE TABLE IF NOT EXISTS relay_inbox_event (
                cursor INTEGER PRIMARY KEY CHECK (cursor>0), event_id TEXT NOT NULL UNIQUE,
                result_id TEXT NOT NULL, revision INTEGER NOT NULL CHECK (revision>0), event_digest TEXT NOT NULL,
                representation_digest TEXT NOT NULL, handoff_id TEXT NOT NULL UNIQUE, stored_at TEXT NOT NULL,
                original_event BLOB NOT NULL, representation BLOB NOT NULL, idempotency_key TEXT NOT NULL UNIQUE,
                cloud_handoff BLOB, state INTEGER NOT NULL DEFAULT 0 CHECK (state BETWEEN 0 AND 8),
                attempt_count INTEGER NOT NULL DEFAULT 0, attempt_id TEXT, expires_at_ms INTEGER, due_at_ms INTEGER NOT NULL DEFAULT 0,
                reason TEXT, application_receipt_id TEXT UNIQUE, application_digest TEXT, application_evidence BLOB,
                application_notification BLOB,
                correction_assertion_id TEXT, correction_assertion_sha256 TEXT, predecessor_event_id TEXT,
                predecessor_handoff_id TEXT, predecessor_application_receipt_id TEXT,
                predecessor_cloud_acceptance_id TEXT, predecessor_application_evidence_sha256 TEXT,
                UNIQUE (result_id,revision)
            );
            CREATE INDEX IF NOT EXISTS relay_pending_handoff ON relay_inbox_event(cursor) WHERE cloud_handoff IS NULL;
            CREATE INDEX IF NOT EXISTS relay_ready_event ON relay_inbox_event(due_at_ms,cursor) WHERE state=1;
            CREATE TABLE IF NOT EXISTS relay_inbox_attempt_log (
                event_id TEXT NOT NULL REFERENCES relay_inbox_event(event_id), attempt_id TEXT NOT NULL,
                transition INTEGER NOT NULL, reason TEXT, occurred_at_ms INTEGER NOT NULL,
                PRIMARY KEY (event_id,attempt_id,transition)
            );
            """);
        schema.ExecuteNonQuery();

        EnsureColumn(db, tx, "correction_assertion_id", "TEXT");
        EnsureColumn(db, tx, "correction_assertion_sha256", "TEXT");
        EnsureColumn(db, tx, "predecessor_event_id", "TEXT");
        EnsureColumn(db, tx, "predecessor_handoff_id", "TEXT");
        EnsureColumn(db, tx, "predecessor_application_receipt_id", "TEXT");
        EnsureColumn(db, tx, "predecessor_cloud_acceptance_id", "TEXT");
        EnsureColumn(db, tx, "predecessor_application_evidence_sha256", "TEXT");

        var scope = HMACSHA256.HashData(identityKey, Encoding.UTF8.GetBytes(bindingText));
        using var read = Command(db, tx, "SELECT scope_proof FROM relay_inbox_state WHERE id=1");
        if (read.ExecuteScalar() is byte[] prior)
        {
            if (!CryptographicOperations.FixedTimeEquals(prior, scope))
                throw new CryptographicException("The relay journal does not belong to this route or key.");
        }
        else
        {
            using var seed = Command(db, tx, "INSERT INTO relay_inbox_state VALUES (1,$scope,0,0)", ("$scope", scope));
            seed.ExecuteNonQuery();
        }
        tx.Commit();
    }

    private static void EnsureColumn(SqliteConnection db, SqliteTransaction tx, string column, string type)
    {
        using var columns = Command(db, tx, "PRAGMA table_info(relay_inbox_event)");
        using var row = columns.ExecuteReader();
        while (row.Read())
            if (string.Equals(row.GetString(1), column, StringComparison.Ordinal))
                return;
        row.Close();
        using var add = Command(db, tx, $"ALTER TABLE relay_inbox_event ADD COLUMN {column} {type}");
        add.ExecuteNonQuery();
    }

    private SqliteConnection Open()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        var db = new SqliteConnection(connectionString);
        try
        {
            db.Open();
            using var durability = Command(db, null, "PRAGMA synchronous=FULL");
            durability.ExecuteNonQuery();
            return db;
        }
        catch
        {
            db.Dispose();
            throw;
        }
    }

    private byte[] Protect(ReadOnlySpan<byte> bytes, Guid eventId, string part)
    {
        var sealedBytes = new byte[1 + NonceBytes + TagBytes + bytes.Length];
        sealedBytes[0] = Format;
        var nonce = sealedBytes.AsSpan(1, NonceBytes);
        RandomNumberGenerator.Fill(nonce);
        using var aead = new AesGcm(encryptionKey, TagBytes);
        aead.Encrypt(nonce, bytes, sealedBytes.AsSpan(1 + NonceBytes + TagBytes), sealedBytes.AsSpan(1 + NonceBytes, TagBytes),
            AdditionalData(eventId, part));
        return sealedBytes;
    }

    private byte[] Unprotect(byte[] bytes, Guid eventId, string part)
    {
        if (bytes.Length <= 1 + NonceBytes + TagBytes || bytes[0] != Format)
            throw new CryptographicException("The encrypted relay record is invalid.");
        var plain = new byte[bytes.Length - 1 - NonceBytes - TagBytes];
        using var aead = new AesGcm(encryptionKey, TagBytes);
        aead.Decrypt(bytes.AsSpan(1, NonceBytes), bytes.AsSpan(1 + NonceBytes + TagBytes), bytes.AsSpan(1 + NonceBytes, TagBytes),
            plain, AdditionalData(eventId, part));
        return plain;
    }

    private byte[] AdditionalData(Guid eventId, string part) => Encoding.UTF8.GetBytes($"{bindingText}|{eventId:D}|{part}");

    private static SqliteCommand Command(SqliteConnection connection, SqliteTransaction? tx, string text,
        params (string Name, object? Value)[] arguments)
    {
        var command = connection.CreateCommand();
        command.Transaction = tx;
        command.CommandText = text;
        foreach (var (name, value) in arguments)
            command.Parameters.AddWithValue(name, value is RelayEventState state ? (int)state : value ?? DBNull.Value);
        return command;
    }

    private static long ReadHead(SqliteConnection db, SqliteTransaction? tx)
    {
        using var query = Command(db, tx, "SELECT last_cursor FROM relay_inbox_state WHERE id=1");
        return Convert.ToInt64(query.ExecuteScalar(), CultureInfo.InvariantCulture);
    }

    private bool ReservePage(SqliteConnection db, SqliteTransaction tx, long newBytes, long last)
    {
        if (newBytes == 0)
            return true;
        if (newBytes > maximumBytes || new DriveInfo(volume).AvailableFreeSpace - minimumFreeBytes < newBytes)
            return false;
        using var reserve = Command(db, tx, """
            UPDATE relay_inbox_state SET last_cursor=$last,reserved_bytes=reserved_bytes+$bytes
            WHERE id=1 AND reserved_bytes<=$capacity
            """, ("$last", last), ("$bytes", newBytes), ("$capacity", maximumBytes - newBytes));
        return reserve.ExecuteNonQuery() == 1;
    }

    private static bool IsStorageFailure(Exception error) => error is SqliteException or IOException or UnauthorizedAccessException;

    public void Dispose()
    {
        if (disposed)
            return;
        disposed = true;
        CryptographicOperations.ZeroMemory(encryptionKey);
        CryptographicOperations.ZeroMemory(identityKey);
    }
}
