using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Receipts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Consumer.RelayReference;

internal sealed record TransportSubmission(Guid HandoffId, Guid AttemptId, string IdempotencyKey);
internal sealed record TransportAcceptance(string SchemaVersion, string State, Guid RouteId, Guid HandoffId, Guid EventId,
    Guid AttemptId, string RepresentationSha256);

internal sealed class ReceiverStore
{
    private readonly ReceiverOptions options;
    private readonly X509Certificate2 signer;
    private readonly string connectionString;

    internal ReceiverStore(ReceiverOptions options, X509Certificate2 signer)
    {
        this.options = options;
        this.signer = signer;
        var file = Path.Combine(options.StateDirectory, "receiver.sqlite");
        foreach (var path in new[] { file, file + "-wal", file + "-shm" })
            PrivateFiles.CheckFile(path, required: false);
        if (OperatingSystem.IsLinux())
        {
            using var created = new FileStream(file, new FileStreamOptions
            {
                Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.ReadWrite,
                UnixCreateMode = PrivateFiles.ReadWrite
            });
        }
        connectionString = new SqliteConnectionStringBuilder { DataSource = file, DefaultTimeout = 2, Pooling = false,
            ForeignKeys = true }.ToString();
        Initialize();
    }

    internal TransportAcceptance? Stage(TransportSubmission request, byte[] body)
    {
        if (body.Length is < 1 or > 65_536 || WireJson.Sha256(body) != options.RepresentationSha256)
            return null;
        var typed = JsonSerializer.Deserialize<CanonicalCaptureV2>(body, WireJson.Options);
        if (typed is not { SchemaVersion: "2.0", Revision: 1, RecordType: "SYNTHETIC_CAPTURE",
            Decision.Disposition: "TECHNICALLY_ELIGIBLE" } || typed.ResultId != options.ResultId)
            return null;

        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        using var prior = Command(db, tx, "SELECT handoff,attempt,idempotency,representation FROM transit WHERE event_id=$event",
            ("$event", options.EventId.ToString("D")));
        bool seen;
        using (var row = prior.ExecuteReader())
        {
            seen = row.Read();
            if (seen && (row.GetString(0) != request.HandoffId.ToString("D") || row.GetString(1) != request.AttemptId.ToString("D") ||
                row.GetString(2) != request.IdempotencyKey || !((byte[])row[3]).AsSpan().SequenceEqual(body)))
                return null;
        }
        using var command = seen
            ? Command(db, tx, "UPDATE transit SET transport_count=MIN(transport_count+1,2147483647) WHERE event_id=$event",
                ("$event", options.EventId.ToString("D")))
            : Command(db, tx, "INSERT INTO transit VALUES ($event,$handoff,$attempt,$key,$representation,1)",
                ("$event", options.EventId.ToString("D")), ("$handoff", request.HandoffId.ToString("D")),
                ("$attempt", request.AttemptId.ToString("D")), ("$key", request.IdempotencyKey), ("$representation", body));
        command.ExecuteNonQuery();
        tx.Commit();
        return new("2.0", "TRANSPORT_ACCEPTED", options.RouteId, request.HandoffId, options.EventId, request.AttemptId,
            options.RepresentationSha256);
    }

    internal byte[]? CommitApplication()
    {
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        using var prior = Command(db, tx, "SELECT signed_receipt FROM application WHERE event_id=$event",
            ("$event", options.EventId.ToString("D")));
        if (prior.ExecuteScalar() is byte[] exact)
            return exact;
        using var query = Command(db, tx, "SELECT handoff,attempt,idempotency,representation FROM transit WHERE event_id=$event",
            ("$event", options.EventId.ToString("D")));
        RelayTargetReceiptV2 receipt;
        byte[] representation;
        using (var row = query.ExecuteReader())
        {
            if (!row.Read())
                return null;
            var commitId = Guid.NewGuid();
            representation = (byte[])row[3];
            if (WireJson.Sha256(representation) != options.RepresentationSha256)
                throw new InvalidDataException("The staged representation failed integrity verification.");
            receipt = new("2.0", options.TenantId, options.FacilityId, options.RelayId, options.RouteId, options.DestinationId,
                options.GrantEpoch, Guid.Parse(row.GetString(0)), options.EventId, options.ResultId, 1, options.RepresentationSha256,
                Guid.Parse(row.GetString(1)), row.GetString(2), Guid.NewGuid(), "APPLICATION_CONFIRMED",
                $"synthetic:{commitId:D}", WireJson.Utc(DateTimeOffset.UtcNow));
        }
        var body = JsonSerializer.SerializeToUtf8Bytes(receipt, WireJson.Options);
        var cms = new SignedCms(new ContentInfo(body), detached: true);
        // The receiving application owns this signer. No signing credential is available to the relay.
        lock (signer)
        {
            cms.ComputeSignature(new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, signer)
            {
                DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"), IncludeOption = X509IncludeOption.EndCertOnly
            });
        }
        var wrapper = new RelayTargetReceiptSubmissionV2(Convert.ToBase64String(body), Convert.ToBase64String(cms.Encode()));
        if (RelayTargetProof.Verify(wrapper, options.TargetSignerSha256, options.RelayCloudKeySha256, DateTimeOffset.UtcNow) != receipt)
            throw new CryptographicException("The target signature failed the exact authorized receipt contract.");

        exact = wrapper.Encode();
        using var commit = Command(db, tx, """
            INSERT INTO application (event_id,receipt_id,representation,signed_receipt,receipt_digest)
            VALUES ($event,$receipt,$body,$proof,$proofDigest)
            """, ("$event", options.EventId.ToString("D")), ("$receipt", receipt.ApplicationReceiptId.ToString("D")),
            ("$body", representation), ("$proof", exact), ("$proofDigest", WireJson.Sha256(exact)));
        commit.ExecuteNonQuery();
        tx.Commit();
        return exact;
    }

    internal ReceiverWorkspaceSnapshot ReadWorkspace()
    {
        using var db = Open();
        using var query = Command(db, null, """
            SELECT t.representation,a.receipt_id,a.receipt_digest,a.signed_receipt,a.representation
            FROM transit t LEFT JOIN application a USING (event_id) WHERE t.event_id=$event
            """, ("$event", options.EventId.ToString("D")));
        using var row = query.ExecuteReader();
        if (!row.Read())
            return new(null, null);
        var body = (byte[])row[0];
        if (WireJson.Sha256(body) != options.RepresentationSha256)
            throw new InvalidDataException("The staged workspace representation failed integrity verification.");
        var representation = JsonSerializer.Deserialize<CanonicalCaptureV2>(body, WireJson.Options);
        if (representation is not { Panel.Observations: not null } || representation.ResultId != options.ResultId)
            throw new InvalidDataException("The workspace representation is outside the configured result.");
        if (row.IsDBNull(1))
            return new(representation, null);

        var exact = (byte[])row[3];
        var receiptId = row.GetString(1);
        if (WireJson.Sha256(exact) != row.GetString(2) || !body.AsSpan().SequenceEqual((byte[])row[4]) ||
            RelayTargetReceiptSubmissionV2.Decode(exact)?.DecodeParts() is not { } parts ||
            JsonSerializer.Deserialize<RelayTargetReceiptV2>(parts.Body, WireJson.Options) is not { } receipt ||
            receipt.ApplicationReceiptId.ToString("D") != receiptId || receipt.EventId != options.EventId ||
            receipt.ResultId != options.ResultId || receipt.RepresentationSha256 != options.RepresentationSha256)
            throw new InvalidDataException("The workspace application evidence failed integrity verification.");
        return new(representation, receiptId);
    }

    internal byte[]? ReadReceipt()
    {
        using var db = Open();
        using var read = Command(db, null, "SELECT signed_receipt,receipt_digest FROM application WHERE event_id=$event",
            ("$event", options.EventId.ToString("D")));
        using var row = read.ExecuteReader();
        if (!row.Read())
            return null;
        var exact = (byte[])row[0];
        return WireJson.Sha256(exact) == row.GetString(1) ? exact : throw new InvalidDataException("The receipt digest changed.");
    }

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(connectionString);
        try
        {
            connection.Open();
            using var pragma = Command(connection, null, "PRAGMA synchronous=FULL");
            pragma.ExecuteNonQuery();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private void Initialize()
    {
        using var db = Open();
        using var pragma = Command(db, null, "PRAGMA journal_mode=WAL");
        if ((pragma.ExecuteScalar() as string) != "wal")
            throw new IOException("The reference receiving app requires a durable journal.");
        using var tx = db.BeginTransaction(deferred: false);
        using var schema = Command(db, tx, """
            CREATE TABLE IF NOT EXISTS binding (id INTEGER PRIMARY KEY CHECK(id=1), digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS transit (event_id TEXT PRIMARY KEY, handoff TEXT NOT NULL,
                attempt TEXT NOT NULL, idempotency TEXT NOT NULL UNIQUE, representation BLOB NOT NULL,
                transport_count INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS application (event_id TEXT PRIMARY KEY REFERENCES transit(event_id),
                receipt_id TEXT NOT NULL UNIQUE, representation BLOB NOT NULL, signed_receipt BLOB NOT NULL, receipt_digest TEXT NOT NULL);
            """);
        schema.ExecuteNonQuery();
        var binding = WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(new
        {
            options.TenantId, options.FacilityId, options.RelayId, options.RouteId, options.DestinationId,
            options.EventId, options.ResultId, options.GrantEpoch, options.RepresentationSha256
        }, WireJson.Options));
        using var check = Command(db, tx, "SELECT digest FROM binding WHERE id=1");
        if (check.ExecuteScalar() is string retained && retained != binding)
            throw new InvalidDataException("A receiving journal cannot change fixture identity.");
        using var seed = Command(db, tx, "INSERT OR IGNORE INTO binding VALUES (1,$digest)", ("$digest", binding));
        seed.ExecuteNonQuery();
        tx.Commit();
    }

    private static SqliteCommand Command(SqliteConnection db, SqliteTransaction? tx, string sql,
        params (string, object)[] values)
    {
        var command = db.CreateCommand();
        command.Transaction = tx;
        command.CommandText = sql;
        foreach (var (name, value) in values)
            command.Parameters.AddWithValue(name, value);
        return command;
    }
}

internal sealed record ReceiverWorkspaceSnapshot(CanonicalCaptureV2? Representation, string? ReceiptId);
