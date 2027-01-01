using System.Text.Json;
using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Rollout;

public sealed partial class RolloutCoordinator
{
    private const int MaxProofBytes = 16_384;
    private readonly string connectionString;
    private readonly TimeProvider clock;
    private readonly IRolloutAuthority authority;

    public RolloutCoordinator(string databasePath, IRolloutAuthority authority, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(authority);
        ArgumentNullException.ThrowIfNull(clock);
        this.authority = authority;
        this.clock = clock;
        var path = Path.GetFullPath(databasePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path, DefaultTimeout = 2, Pooling = false, ForeignKeys = true,
        }.ToString();
        Initialize();
    }

    private void Initialize()
    {
        using var db = Open();
        using var wal = Command(db, null, "PRAGMA journal_mode=WAL");
        if (!string.Equals(wal.ExecuteScalar() as string, "wal", StringComparison.OrdinalIgnoreCase))
            throw new IOException("Rollout coordination requires durable SQLite WAL.");

        using var ddl = Command(db, null, """
            CREATE TABLE IF NOT EXISTS rollout_lane (
                tenant TEXT NOT NULL,facility TEXT NOT NULL,device TEXT NOT NULL,host TEXT NOT NULL,
                snapshot BLOB NOT NULL, historical_baseline BLOB NOT NULL, trusted_wall TEXT NOT NULL,
                PRIMARY KEY(tenant,facility,device)
            );
            CREATE TABLE IF NOT EXISTS rollout_campaign (
                tenant TEXT NOT NULL,facility TEXT NOT NULL,campaign TEXT NOT NULL,policy BLOB NOT NULL,
                PRIMARY KEY(tenant,facility,campaign)
            );
            CREATE TABLE IF NOT EXISTS rollout_operation (
                tenant TEXT NOT NULL,facility TEXT NOT NULL,device TEXT NOT NULL,host TEXT NOT NULL,
                operation TEXT NOT NULL,campaign TEXT NOT NULL,ring INTEGER NOT NULL,phase INTEGER NOT NULL,
                snapshot BLOB NOT NULL,plan_digest TEXT NOT NULL,
                PRIMARY KEY(tenant,facility,device,operation),
                UNIQUE(tenant,facility,device,campaign),
                FOREIGN KEY(tenant,facility,device) REFERENCES rollout_lane(tenant,facility,device),
                FOREIGN KEY(tenant,facility,campaign) REFERENCES rollout_campaign(tenant,facility,campaign)
            );
            CREATE INDEX IF NOT EXISTS rollout_campaign_progress ON rollout_operation(tenant,facility,campaign,ring,phase);
            CREATE TABLE IF NOT EXISTS rollout_event (
                tenant TEXT NOT NULL,facility TEXT NOT NULL,device TEXT NOT NULL,operation TEXT NOT NULL,event TEXT NOT NULL,
                actor TEXT,request_digest TEXT NOT NULL,receipt BLOB NOT NULL,proof BLOB,
                PRIMARY KEY(tenant,facility,device,operation,event),
                FOREIGN KEY(tenant,facility,device,operation) REFERENCES rollout_operation(tenant,facility,device,operation)
            );
            """);
        ddl.ExecuteNonQuery();
    }

    private SqliteConnection Open()
    {
        var db = new SqliteConnection(connectionString);
        try
        {
            db.Open();
            using var setting = Command(db, null, "PRAGMA synchronous=FULL");
            setting.ExecuteNonQuery();
            return db;
        }
        catch
        {
            db.Dispose();
            throw;
        }
    }

    private static byte[] Encode<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, WireJson.Options);

    private static T Decode<T>(byte[] bytes) where T : class =>
        JsonSerializer.Deserialize<T>(bytes, WireJson.Options) ??
            throw new InvalidDataException("Durable rollout evidence is missing.");

    private static SqliteCommand Command(SqliteConnection db, SqliteTransaction? tx, string sql, params (string Name, object? Value)[] items)
    {
        var command = db.CreateCommand();
        command.CommandText = sql;
        command.Transaction = tx;
        foreach (var (name, value) in items)
            command.Parameters.AddWithValue(name, value is Enum e ? Convert.ToInt32(e, System.Globalization.CultureInfo.InvariantCulture) :
                value ?? DBNull.Value);
        return command;
    }

    private static (string, object?)[] Scope(RolloutScope value, params (string, object?)[] more) =>
        [("tenant", value.TenantId.ToString("D")), ("facility", value.FacilityId.ToString("D")), ("host", value.HostId.ToString("D")),
            ("device", value.DeviceId.ToString("D")), .. more];

    private static RolloutLane? LoadLane(SqliteConnection db, SqliteTransaction? tx, RolloutScope scope)
    {
        using var read = Command(db, tx, """
            SELECT snapshot FROM rollout_lane WHERE tenant=$tenant AND facility=$facility AND device=$device AND host=$host
            """, Scope(scope));
        return read.ExecuteScalar() is byte[] bytes ? Decode<RolloutLane>(bytes) : null;
    }

    private static (RolloutOperation? Operation, string? PlanDigest) LoadOperation(SqliteConnection db, SqliteTransaction? tx,
        RolloutScope scope, Guid operation)
    {
        using var read = Command(db, tx, """
            SELECT snapshot,plan_digest FROM rollout_operation
            WHERE tenant=$tenant AND facility=$facility AND device=$device AND host=$host AND operation=$operation
            """, Scope(scope, ("operation", operation.ToString("D"))));
        using var row = read.ExecuteReader();
        return row.Read() ? (Decode<RolloutOperation>((byte[])row[0]), row.GetString(1)) : (null, null);
    }

    private static bool AdvanceTime(SqliteConnection db, SqliteTransaction tx, RolloutScope scope, DateTimeOffset now)
    {
        using var command = Command(db, tx, """
            UPDATE rollout_lane SET trusted_wall=$now
            WHERE tenant=$tenant AND facility=$facility AND device=$device AND host=$host AND trusted_wall<=$now
            """, Scope(scope, ("now", WireJson.Utc(now))));
        return command.ExecuteNonQuery() == 1;
    }

    private static void UpdateLane(SqliteConnection db, SqliteTransaction tx, RolloutLane lane)
    {
        using var command = Command(db, tx, """
            UPDATE rollout_lane SET snapshot=$snapshot WHERE tenant=$tenant AND facility=$facility AND device=$device AND host=$host
            """, Scope(lane.Scope, ("snapshot", Encode(lane))));
        if (command.ExecuteNonQuery() != 1)
            throw new InvalidDataException("The locked rollout lane could not be updated.");
    }

    private static void UpdateOperation(SqliteConnection db, SqliteTransaction tx, RolloutOperation operation)
    {
        using var command = Command(db, tx, """
            UPDATE rollout_operation SET phase=$phase,snapshot=$snapshot
            WHERE tenant=$tenant AND facility=$facility AND device=$device AND host=$host AND operation=$operation
            """, Scope(operation.Scope, ("snapshot", Encode(operation)), ("phase", operation.Phase),
                ("operation", operation.Plan.OperationId.ToString("D"))));
        if (command.ExecuteNonQuery() != 1)
            throw new InvalidDataException("The locked rollout operation could not be updated.");
    }

    private static RolloutResult? Replay(SqliteConnection db, SqliteTransaction tx, RolloutScope scope, Guid operation, Guid evt,
        Guid? actor, string digest)
    {
        using var read = Command(db, tx, """
            SELECT actor,request_digest,receipt FROM rollout_event
            WHERE tenant=$tenant AND facility=$facility AND device=$device AND operation=$operation AND event=$event
            """, Scope(scope, ("operation", operation.ToString("D")), ("event", evt.ToString("D"))));
        using var row = read.ExecuteReader();
        if (!row.Read())
            return null;
        var originalActor = row.IsDBNull(0) ? null : row.GetString(0);
        return originalActor == actor?.ToString("D") && row.GetString(1) == digest
            ? new(RolloutResultCode.ExactReplay, Decode<RolloutOperation>((byte[])row[2])) : new(RolloutResultCode.Conflict);
    }

    private static void RecordDecision(SqliteConnection db, SqliteTransaction tx, RolloutOperation operation, Guid evt, Guid? actor,
        string requestDigest, byte[]? proof)
    {
        using var insert = Command(db, tx, """
            INSERT INTO rollout_event (tenant,facility,device,operation,event,actor,request_digest,receipt,proof)
            VALUES ($tenant,$facility,$device,$operation,$event,$actor,$digest,$receipt,$proof)
            """, Scope(operation.Scope, ("operation", operation.Plan.OperationId.ToString("D")), ("event", evt.ToString("D")),
                ("actor", actor?.ToString("D")), ("digest", requestDigest), ("receipt", Encode(operation)), ("proof", proof)));
        insert.ExecuteNonQuery();
    }

    private static bool RecordPolicy(SqliteConnection db, SqliteTransaction tx, RolloutScope scope, RolloutPolicy policy)
    {
        var key = Scope(scope, ("campaign", policy.CampaignId.ToString("D")));
        using var read = Command(db, tx, "SELECT policy FROM rollout_campaign WHERE tenant=$tenant AND facility=$facility AND campaign=$campaign", key);
        if (read.ExecuteScalar() is byte[] bytes)
            return Decode<RolloutPolicy>(bytes) == policy;

        using var insert = Command(db, tx, "INSERT INTO rollout_campaign VALUES ($tenant,$facility,$campaign,$policy)",
            [.. key, ("policy", Encode(policy))]);
        return insert.ExecuteNonQuery() == 1;
    }

    private static RolloutPolicy? LoadPolicy(SqliteConnection db, SqliteTransaction? tx, RolloutScope scope, Guid id)
    {
        using var read = Command(db, tx, "SELECT policy FROM rollout_campaign WHERE tenant=$tenant AND facility=$facility AND campaign=$campaign",
            Scope(scope, ("campaign", id.ToString("D"))));
        return read.ExecuteScalar() is byte[] bytes ? Decode<RolloutPolicy>(bytes) : null;
    }
}
