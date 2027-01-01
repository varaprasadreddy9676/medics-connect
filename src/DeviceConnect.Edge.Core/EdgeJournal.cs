using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Edge.Core;

public sealed class EdgeJournal : IDisposable
{
    private const int KeyVersion = 1;
    private const int RecordOverhead = 512;
    private const int FileIdentityCost = 256;
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const string BadFrame = "BAD_FRAME";
    private const string Conflict = "CONFLICT";
    private const string Storage = "STORAGE";

    private readonly string connectionString;
    private readonly byte[] encryptionKey;
    private readonly byte[] indexKey;
    private readonly string binding;
    private readonly string volume;
    private readonly long maxStoredBytes;
    private readonly long minimumFreeBytes;
    private volatile string? currentError;
    private bool disposed;

    public EdgeJournal(
        string path,
        LaneIdentity lane,
        byte[] key,
        long maxStoredBytes = 104_857_600,
        long minimumFreeBytes = 67_108_864)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentOutOfRangeException.ThrowIfNegative(minimumFreeBytes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxStoredBytes);
        if (key.Length != 32)
        {
            throw new ArgumentException("The journal requires a 256-bit data key.", nameof(key));
        }

        Lane = lane;
        binding = lane.JournalBinding();
        this.maxStoredBytes = maxStoredBytes;
        this.minimumFreeBytes = minimumFreeBytes;

        var fullPath = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
        volume = new DriveInfo(Path.GetPathRoot(fullPath)!).Name;
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = fullPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
            DefaultTimeout = 2,
        }.ToString();

        var salt = SHA256.HashData(Encoding.UTF8.GetBytes(binding));
        encryptionKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, salt, "dc/journal/encryption/v1"u8.ToArray());
        indexKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, salt, "dc/journal/index/v1"u8.ToArray());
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

    public LaneIdentity Lane { get; }

    public CaptureResult Capture(ReadOnlySpan<byte> frame, Guid connectionEpoch) =>
        CaptureFrame(frame, connectionEpoch, null);

    internal CaptureResult CaptureReadyFile(ReadOnlySpan<byte> frame, Guid connectionEpoch, Guid artifactId)
    {
        if (artifactId == Guid.Empty || SimulatorLine.ReadMessageId(frame) is null)
            return new CaptureResult(null, null, "", "FILE_REFERENCE_FRAME_INVALID");
        return CaptureFrame(frame, connectionEpoch, artifactId);
    }

    private CaptureResult CaptureFrame(ReadOnlySpan<byte> frame, Guid connectionEpoch, Guid? artifactId)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (connectionEpoch == Guid.Empty || frame.Length is < 1 or > SimulatorLine.MaximumBytes ||
            frame[^1] != (byte)'\n' || frame[..^1].Contains((byte)'\n'))
        {
            throw new ArgumentException("Capture requires one complete bounded frame and a connection epoch.");
        }

        var sourceId = SimulatorLine.ReadMessageId(frame);
        try
        {
            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);
            var digest = WireJson.Sha256(frame);
            var newFileIdentity = false;
            if (artifactId is { } marker)
            {
                using var pinned = Command(connection, transaction,
                    "SELECT payload_digest FROM reference_file_identity WHERE artifact_id=$artifact",
                    ("$artifact", marker.ToString("D")));
                var retained = pinned.ExecuteScalar() as string;
                if (retained is not null && digest != retained)
                    return new CaptureResult(null, null, "", "FILE_IDENTITY_CONFLICT");
                newFileIdentity = retained is null;
            }
            byte[]? sourceIndex = sourceId is null ? null : HMACSHA256.HashData(indexKey, Encoding.ASCII.GetBytes(sourceId));
            var disposition = sourceId is null ? BadFrame : "";
            if (sourceIndex is not null)
            {
                using var lookup = Command(connection, transaction, """
                    SELECT raw_id, sequence, disposition, protected_data FROM frames
                    WHERE source_index = $source AND payload_digest = $digest
                    """, ("$source", sourceIndex), ("$digest", digest));
                using var reader = lookup.ExecuteReader();
                if (reader.Read())
                {
                    var previousId = Guid.Parse(reader.GetString(0));
                    var previousSequence = reader.GetInt64(1);
                    var previousDisposition = reader.GetString(2);
                    var previous = DecodeEnvelope((byte[])reader[3], previousId, previousSequence, previousDisposition);
                    if (previous.SourceMessageId != sourceId || !frame.SequenceEqual(previous.DecodePayload()))
                    {
                        throw new CryptographicException("Journal retransmission evidence failed verification.");
                    }

                    reader.Close();
                    if (newFileIdentity && artifactId is { } markerId && previousDisposition.Length == 0)
                    {
                        using var current = Command(connection, transaction, "SELECT storage_cost FROM journal_state WHERE id=1");
                        if (!CanStore(Convert.ToInt64(current.ExecuteScalar(), CultureInfo.InvariantCulture), FileIdentityCost))
                            return StorageRefusal(sourceId);
                        BindFileIdentity(connection, transaction, markerId, digest, previousId);
                        UpdateCost(connection, transaction, FileIdentityCost, null, null);
                    }
                    transaction.Commit();
                    return Reply(previousId, previousSequence, sourceId, previousDisposition) with { ExactReplay = true };
                }

                reader.Close();
                using var checkCollision = Command(connection, transaction,
                    "SELECT 1 FROM frames WHERE source_index = $source LIMIT 1", ("$source", sourceIndex));
                if (checkCollision.ExecuteScalar() is not null)
                {
                    disposition = Conflict;
                }
            }

            using var state = Command(connection, transaction, "SELECT last_sequence, storage_cost FROM journal_state WHERE id = 1");
            using var stateReader = state.ExecuteReader();
            if (!stateReader.Read())
            {
                throw new InvalidDataException("Journal state is missing.");
            }

            var lastSequence = stateReader.GetInt64(0);
            var used = stateReader.GetInt64(1);
            stateReader.Close();

            if (lastSequence == long.MaxValue)
            {
                return StorageRefusal(sourceId);
            }

            var sequence = lastSequence + 1;
            var rawId = Guid.NewGuid();
            var receivedAtUtc = WireJson.Utc(DateTimeOffset.UtcNow);
            var envelope = new RawEnvelope(
                "1.0", rawId.ToString("D"), Lane.GatewayId.ToString("D"), Lane.AssignmentId.ToString("D"),
                Lane.GenerationText, sequence.ToString(CultureInfo.InvariantCulture), Lane.DeviceId.ToString("D"),
                Lane.ProfileLockSha256, connectionEpoch.ToString("D"), receivedAtUtc, "dc.sim.line.v1", "text/plain",
                sourceId, frame.Length, digest, Convert.ToBase64String(frame));
            var protectedData = Protect(JsonSerializer.SerializeToUtf8Bytes(envelope, WireJson.Options),
                FrameAad(rawId, sequence, disposition));
            var cost = protectedData.Length + RecordOverhead + (newFileIdentity && disposition.Length == 0 ? FileIdentityCost : 0);
            if (!CanStore(used, cost))
            {
                return StorageRefusal(sourceId);
            }

            using var insert = Command(connection, transaction, """
                INSERT INTO frames (sequence, raw_id, disposition, received_at_utc, payload_digest, byte_length, source_index, protected_data)
                VALUES ($sequence, $raw, $disposition, $time, $digest, $length, $source, $data)
                """, ("$sequence", sequence), ("$raw", rawId.ToString("D")), ("$disposition", disposition),
                ("$time", receivedAtUtc), ("$digest", digest), ("$length", frame.Length), ("$source", sourceIndex), ("$data", protectedData));
            insert.ExecuteNonQuery();
            if (newFileIdentity && artifactId is { } markerIdForInsert && disposition.Length == 0)
                BindFileIdentity(connection, transaction, markerIdForInsert, digest, rawId);
            UpdateCost(connection, transaction, cost, sequence, disposition.Length == 0 ? null : disposition);
            transaction.Commit();
            currentError = null;
            return Reply(rawId, sequence, sourceId, disposition);
        }
        catch (Exception exception) when (IsStorageFailure(exception))
        {
            return StorageRefusal(sourceId);
        }
    }

    private static void BindFileIdentity(SqliteConnection connection, SqliteTransaction transaction, Guid marker,
        string digest, Guid rawId)
    {
        using var insert = Command(connection, transaction, """
            INSERT OR IGNORE INTO reference_file_identity(artifact_id,payload_digest,raw_id)
            VALUES ($artifact,$digest,$raw)
            """, ("$artifact", marker.ToString("D")), ("$digest", digest), ("$raw", rawId.ToString("D")));
        insert.ExecuteNonQuery();
    }

    public bool RecordIncomplete(ReadOnlySpan<byte> partial, Guid connectionEpoch, string reason)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (partial.Length is < 1 or > SimulatorLine.MaximumBytes || connectionEpoch == Guid.Empty ||
            reason is not ("FRAME_TOO_LONG" or "PARTIAL_TIMEOUT" or "PARTIAL_DISCONNECT"))
        {
            throw new ArgumentException("Incomplete capture incident fields are invalid.");
        }

        try
        {
            using var connection = Open();
            using var transaction = connection.BeginTransaction(deferred: false);
            var id = Guid.NewGuid().ToString("D");
            var observed = WireJson.Utc(DateTimeOffset.UtcNow);
            var aad = Encoding.UTF8.GetBytes(
                $"{binding}|incident|{id}|{connectionEpoch:D}|{reason}|{observed}|{KeyVersion}");
            var payload = Protect(partial, aad);
            var cost = payload.Length + RecordOverhead;
            using var usage = Command(connection, transaction, "SELECT storage_cost FROM journal_state WHERE id = 1");
            if (!CanStore(Convert.ToInt64(usage.ExecuteScalar(), CultureInfo.InvariantCulture), cost))
            {
                return false;
            }

            using var insert = Command(connection, transaction, """
                INSERT INTO frame_incidents (id, epoch, reason, observed_at_utc, protected_data)
                VALUES ($id, $epoch, $reason, $observed, $data)
                """, ("$id", id), ("$epoch", connectionEpoch.ToString("D")), ("$reason", reason),
                ("$observed", observed), ("$data", payload));
            insert.ExecuteNonQuery();
            UpdateCost(connection, transaction, cost, null, reason);
            transaction.Commit();
            return true;
        }
        catch (Exception exception) when (IsStorageFailure(exception))
        {
            return false;
        }
    }

    public RawEnvelope? ReadPending()
    {
        using var connection = Open();
        using var command = Command(connection, null, """
            SELECT raw_id, sequence, disposition, protected_data
            FROM frames WHERE receipt IS NULL ORDER BY sequence LIMIT 1
            """);
        using var reader = command.ExecuteReader();
        return reader.Read() ? DecodeEnvelope((byte[])reader[3], Guid.Parse(reader.GetString(0)),
            reader.GetInt64(1), reader.GetString(2)) : null;
    }

    public bool RecordReceipt(RawReceipt receipt)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: false);
        using var select = Command(connection, transaction, """
            SELECT sequence, disposition, protected_data, receipt FROM frames WHERE raw_id = $id
            """, ("$id", receipt.RawId));
        using var reader = select.ExecuteReader();
        if (!reader.Read())
        {
            return false;
        }

        var sequence = reader.GetInt64(0);
        var envelope = DecodeEnvelope((byte[])reader[2], Guid.Parse(receipt.RawId), sequence, reader.GetString(1));
        var existing = reader.IsDBNull(3) ? null : reader.GetString(3);
        reader.Close();
        if (!receipt.Matches(envelope))
        {
            return false;
        }

        if (existing is not null)
        {
            return JsonSerializer.Deserialize<RawReceipt>(existing, WireJson.Options) == receipt;
        }

        using var update = Command(connection, transaction, """
            UPDATE frames SET receipt = $receipt, receipt_at_utc = $received
            WHERE receipt IS NULL AND sequence = $sequence
              AND sequence = (SELECT MIN(sequence) FROM frames WHERE receipt IS NULL)
            """, ("$receipt", JsonSerializer.Serialize(receipt, WireJson.Options)),
            ("$received", WireJson.Utc(DateTimeOffset.UtcNow)), ("$sequence", sequence));
        if (update.ExecuteNonQuery() != 1)
        {
            return false;
        }

        transaction.Commit();
        return true;
    }

    internal string? ReadUploadHold()
    {
        using var connection = Open();
        using var command = Command(connection, null, "SELECT upload_hold FROM journal_state WHERE id = 1");
        return command.ExecuteScalar() as string;
    }

    internal bool HoldUpload(string rawId, string errorCode)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: false);
        using var command = Command(connection, transaction, """
            UPDATE journal_state SET upload_hold = $reason
            WHERE id = 1 AND upload_hold IS NULL AND $raw_id = (
                SELECT raw_id FROM frames WHERE receipt IS NULL ORDER BY sequence LIMIT 1
            )
            """, ("$reason", errorCode), ("$raw_id", rawId));
        var held = command.ExecuteNonQuery() == 1;
        transaction.Commit();
        return held;
    }

    public JournalStatus GetStatus()
    {
        using var connection = Open();
        using var command = Command(connection, null, """
            SELECT COUNT(sequence), COALESCE(SUM(byte_length), 0), MIN(received_at_utc),
                (SELECT MAX(receipt_at_utc) FROM frames),
                (SELECT storage_cost FROM journal_state WHERE id = 1),
                (SELECT COALESCE(upload_hold, last_error_code) FROM journal_state WHERE id = 1)
            FROM frames WHERE receipt IS NULL
            """);
        using var reader = command.ExecuteReader();
        reader.Read();
        long? age = reader.IsDBNull(2) ? null : Math.Max(0, (long)(DateTimeOffset.UtcNow -
            DateTimeOffset.Parse(reader.GetString(2), CultureInfo.InvariantCulture)).TotalSeconds);
        var available = Math.Max(0, Math.Min(maxStoredBytes - reader.GetInt64(4), FreeDiskBytes() - minimumFreeBytes));
        return new JournalStatus(reader.GetInt64(0), reader.GetInt64(1), age, available,
            reader.IsDBNull(3) ? null : reader.GetString(3), currentError ?? (reader.IsDBNull(5) ? null : reader.GetString(5)));
    }

    private void Initialize()
    {
        using var connection = Open();
        using var configure = Command(connection, null, "PRAGMA journal_mode = WAL;");
        if (!string.Equals(configure.ExecuteScalar() as string, "wal", StringComparison.OrdinalIgnoreCase))
        {
            throw new IOException("Durable journal WAL mode is unavailable.");
        }

        using var transaction = connection.BeginTransaction(deferred: false);
        using var incompatible = Command(connection, transaction, "SELECT 1 FROM sqlite_master WHERE name='capture_state' AND type='table'");
        if (incompatible.ExecuteScalar() is not null)
        {
            throw new InvalidDataException("The V2 evidence journal requires its original signed capture mode.");
        }

        using var ddl = Command(connection, transaction, """
            CREATE TABLE IF NOT EXISTS journal_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                scope_check BLOB NOT NULL,
                last_sequence INTEGER NOT NULL DEFAULT 0,
                storage_cost INTEGER NOT NULL DEFAULT 0,
                last_error_code TEXT NULL,
                upload_hold TEXT NULL
            );
            CREATE TABLE IF NOT EXISTS frames (
                sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
                raw_id TEXT NOT NULL UNIQUE,
                disposition TEXT NOT NULL CHECK (disposition IN ('', 'BAD_FRAME', 'CONFLICT')),
                received_at_utc TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                byte_length INTEGER NOT NULL,
                source_index BLOB NULL,
                protected_data BLOB NOT NULL,
                receipt TEXT NULL,
                receipt_at_utc TEXT NULL,
                UNIQUE (source_index, payload_digest)
            );
            CREATE INDEX IF NOT EXISTS pending_frames ON frames (sequence) WHERE receipt IS NULL;
            CREATE TABLE IF NOT EXISTS reference_file_identity (
                artifact_id TEXT PRIMARY KEY,
                payload_digest TEXT NOT NULL,
                raw_id TEXT NOT NULL REFERENCES frames(raw_id)
            );
            CREATE TABLE IF NOT EXISTS frame_incidents (
                id TEXT PRIMARY KEY,
                epoch TEXT NOT NULL,
                reason TEXT NOT NULL,
                observed_at_utc TEXT NOT NULL,
                protected_data BLOB NOT NULL
            );
            """);
        ddl.ExecuteNonQuery();

        var known = HMACSHA256.HashData(indexKey, Encoding.UTF8.GetBytes(binding));
        using var read = Command(connection, transaction, "SELECT scope_check FROM journal_state WHERE id = 1");
        if (read.ExecuteScalar() is byte[] existing)
        {
            if (!CryptographicOperations.FixedTimeEquals(existing, known))
            {
                throw new CryptographicException("The key or assignment does not match this journal.");
            }
        }
        else
        {
            using var insert = Command(connection, transaction,
                "INSERT INTO journal_state (id, scope_check) VALUES (1, $scope)", ("$scope", known));
            insert.ExecuteNonQuery();
        }

        transaction.Commit();
    }

    private SqliteConnection Open()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        var connection = new SqliteConnection(connectionString);
        try
        {
            connection.Open();
            using var configure = Command(connection, null, "PRAGMA synchronous = FULL;");
            configure.ExecuteNonQuery();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private static SqliteCommand Command(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        string sql,
        params (string Name, object? Value)[] bindings)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (name, value) in bindings)
        {
            command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        }
        return command;
    }

    private long FreeDiskBytes() => new DriveInfo(volume).AvailableFreeSpace;

    private bool CanStore(long used, long cost) =>
        used >= 0 && maxStoredBytes - used >= cost && FreeDiskBytes() - minimumFreeBytes >= cost;

    private static void UpdateCost(
        SqliteConnection connection, SqliteTransaction transaction, int cost, long? sequence, string? error)
    {
        using var command = Command(connection, transaction, """
            UPDATE journal_state SET storage_cost = storage_cost + $cost,
                last_sequence = COALESCE($sequence, last_sequence),
                last_error_code = COALESCE($error, last_error_code)
            WHERE id = 1
            """, ("$cost", cost), ("$sequence", sequence), ("$error", error));
        command.ExecuteNonQuery();
    }

    private byte[] Protect(ReadOnlySpan<byte> plaintext, byte[] aad)
    {
        var result = new byte[1 + NonceLength + TagLength + plaintext.Length];
        result[0] = KeyVersion;
        var nonce = result.AsSpan(1, NonceLength);
        RandomNumberGenerator.Fill(nonce);
        using var cipher = new AesGcm(encryptionKey, TagLength);
        cipher.Encrypt(nonce, plaintext, result.AsSpan(1 + NonceLength + TagLength),
            result.AsSpan(1 + NonceLength, TagLength), aad);
        return result;
    }

    private RawEnvelope DecodeEnvelope(byte[] protectedData, Guid id, long sequence, string disposition)
    {
        if (protectedData.Length <= 1 + NonceLength + TagLength || protectedData[0] != KeyVersion)
        {
            throw new CryptographicException("Invalid journal record format.");
        }

        var plaintext = new byte[protectedData.Length - 1 - NonceLength - TagLength];
        try
        {
            using var cipher = new AesGcm(encryptionKey, TagLength);
            cipher.Decrypt(protectedData.AsSpan(1, NonceLength), protectedData.AsSpan(1 + NonceLength + TagLength),
                protectedData.AsSpan(1 + NonceLength, TagLength), plaintext, FrameAad(id, sequence, disposition));
            return JsonSerializer.Deserialize<RawEnvelope>(plaintext, WireJson.Options) ??
                throw new InvalidDataException("Missing journal evidence.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private byte[] FrameAad(Guid id, long sequence, string disposition) => Encoding.UTF8.GetBytes(
        FormattableString.Invariant($"{binding}|frame|{id:D}|{sequence}|{disposition}|{KeyVersion}"));

    private static CaptureResult Reply(Guid id, long sequence, string? sourceId, string disposition) => disposition switch
    {
        "" => new(id, sequence, $"ACK|{sourceId}\n", null),
        Conflict => new(id, sequence, $"NAK|{sourceId}|CONFLICT\n", Conflict),
        _ => new(id, sequence, "NAK||BAD_FRAME\n", BadFrame),
    };

    private CaptureResult StorageRefusal(string? sourceId)
    {
        currentError = Storage;
        return new CaptureResult(null, null, $"NAK|{sourceId}|STORAGE\n", Storage);
    }

    private static bool IsStorageFailure(Exception exception) =>
        exception is SqliteException or IOException or UnauthorizedAccessException;

    public void Dispose()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        CryptographicOperations.ZeroMemory(encryptionKey);
        CryptographicOperations.ZeroMemory(indexKey);
    }
}
