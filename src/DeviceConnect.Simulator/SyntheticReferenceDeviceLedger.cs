using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Simulator;

// A private ledger for invented reference fixtures only. Device Connect's production edge evidence uses its encrypted journal.
public sealed class SyntheticReferenceDeviceLedger
{
    private readonly string database;

    public SyntheticReferenceDeviceLedger(string path, Guid deviceId)
    {
        if (deviceId == Guid.Empty)
        {
            throw new ArgumentException("A reference device identity is required.", nameof(deviceId));
        }

        database = new SqliteConnectionStringBuilder
        {
            DataSource = Path.GetFullPath(path), Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false, DefaultTimeout = 2,
        }.ToString();
        using var connection = Open();
        using var wal = Command(connection, null, "PRAGMA journal_mode=WAL");
        if (!string.Equals(wal.ExecuteScalar() as string, "wal", StringComparison.OrdinalIgnoreCase))
        {
            throw new IOException("The synthetic device WAL is not available.");
        }

        using var transaction = connection.BeginTransaction(deferred: false);
        using var schema = Command(connection, transaction, """
            CREATE TABLE IF NOT EXISTS synthetic_device (id INTEGER PRIMARY KEY CHECK (id=1),device_id TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS acquisitions (
                command_id TEXT PRIMARY KEY,session_id TEXT NOT NULL,source_id TEXT NOT NULL UNIQUE,
                request BLOB NOT NULL,frame BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS acknowledgements (source_id TEXT PRIMARY KEY,raw_id TEXT NOT NULL);
            """);
        schema.ExecuteNonQuery();
        using var known = Command(connection, transaction, "SELECT device_id FROM synthetic_device WHERE id=1");
        var existing = known.ExecuteScalar() as string;
        if (existing is not null && existing != deviceId.ToString("D"))
        {
            throw new IOException("The synthetic ledger belongs to a different reference device.");
        }

        if (existing is null)
        {
            using var seed = Command(connection, transaction, "INSERT INTO synthetic_device(id,device_id) VALUES(1,$device)",
                ("$device", deviceId.ToString("D")));
            seed.ExecuteNonQuery();
        }

        transaction.Commit();
    }

    public int ExecutionCount()
    {
        using var connection = Open();
        using var count = Command(connection, null, "SELECT COUNT(*) FROM acquisitions");
        return Convert.ToInt32(count.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
    }

    internal byte[] Execute(ReferenceAcquireV2 command, Func<byte[]> create)
    {
        var exact = command.Encode();
        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: false);
        using var prior = Command(connection, transaction, "SELECT request,frame FROM acquisitions WHERE command_id=$command",
            ("$command", command.CommandId.ToString("D")));
        using (var row = prior.ExecuteReader())
        {
            if (row.Read())
            {
                if (!exact.AsSpan().SequenceEqual((byte[])row[0]))
                {
                    throw new WireException("SYNTHETIC_COMMAND_IDENTITY_CONFLICT");
                }

                return (byte[])row[1];
            }
        }

        using var bound = Command(connection, transaction, "SELECT COUNT(*) FROM acquisitions");
        if (Convert.ToInt64(bound.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture) >= 4096)
        {
            throw new WireException("SYNTHETIC_CAPTURE_REFUSED");
        }

        var response = create();
        using var insert = Command(connection, transaction, """
            INSERT INTO acquisitions(command_id,session_id,source_id,request,frame)
            VALUES($command,$session,$source,$request,$frame)
            """, ("$command", command.CommandId.ToString("D")), ("$session", command.DeviceSessionId.ToString("D")),
            ("$source", ReferenceCaptureFrameV2.SourceIdForCommand(command.CommandId)), ("$request", exact), ("$frame", response));
        insert.ExecuteNonQuery();
        transaction.Commit();
        return response;
    }

    internal bool HasSource(Guid session, string source)
    {
        using var connection = Open();
        using var lookup = Command(connection, null, "SELECT 1 FROM acquisitions WHERE session_id=$session AND source_id=$source",
            ("$session", session.ToString("D")), ("$source", source));
        return lookup.ExecuteScalar() is not null;
    }

    internal void SaveAck(string source, Guid raw)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: false);
        using var lookup = Command(connection, transaction, "SELECT raw_id FROM acknowledgements WHERE source_id=$source",
            ("$source", source));
        var previous = lookup.ExecuteScalar() as string;
        if (previous is not null && previous != raw.ToString("D"))
        {
            throw new WireException("SYNTHETIC_ACK_IDENTITY_CONFLICT");
        }

        if (previous is null)
        {
            using var insert = Command(connection, transaction, "INSERT INTO acknowledgements(source_id,raw_id) VALUES($source,$raw)",
                ("$source", source), ("$raw", raw.ToString("D")));
            insert.ExecuteNonQuery();
        }

        transaction.Commit();
    }

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(database);
        try
        {
            connection.Open();
            using var setting = Command(connection, null, "PRAGMA synchronous=FULL");
            setting.ExecuteNonQuery();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private static SqliteCommand Command(
        SqliteConnection connection, SqliteTransaction? transaction, string sql, params (string, object)[] args)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (name, value) in args)
        {
            command.Parameters.AddWithValue(name, value);
        }

        return command;
    }
}
