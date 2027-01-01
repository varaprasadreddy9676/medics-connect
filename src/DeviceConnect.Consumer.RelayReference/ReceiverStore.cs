using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Receipts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Consumer.RelayReference;

internal sealed record TransportSubmission(Guid EventId, Guid HandoffId, Guid AttemptId, string IdempotencyKey);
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
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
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

    internal TransportAcceptance? Stage(TransportSubmission request, ReceiverEventSlot slot, byte[] body)
    {
        if (request.EventId != slot.EventId || options.Slot(request.EventId) != slot ||
            body.Length is < 1 or > 65_536 || WireJson.Sha256(body) != slot.RepresentationSha256)
            return null;
        var envelope = new CanonicalCaptureEventV2("2.0", slot.EventId, options.DestinationId, "1",
            slot.IsCorrection ? CanonicalCaptureEventV2.CorrectedEventType : CanonicalCaptureEventV2.EligibleEventType,
            options.ResultId, slot.Revision, slot.RepresentationSha256,
            CanonicalCaptureEventV2.PathFor(options.ResultId, slot.Revision), WireJson.Utc(DateTimeOffset.UtcNow));
        var typed = envelope.ReadDeliverableRepresentation(body);
        if (typed is null || (slot.IsCorrection && !ValidCorrection(typed, request.EventId)))
            return null;

        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        using var prior = Command(db, tx, "SELECT handoff,attempt,idempotency,representation FROM transit WHERE event_id=$event",
            ("$event", request.EventId.ToString("D")));
        bool seen;
        using (var row = prior.ExecuteReader())
        {
            seen = row.Read();
            if (seen && (row.GetString(0) != request.HandoffId.ToString("D") || row.GetString(1) != request.AttemptId.ToString("D") ||
                row.GetString(2) != request.IdempotencyKey || !((byte[])row[3]).AsSpan().SequenceEqual(body)))
                return null;
        }
        if (!seen && slot.IsCorrection && ConfirmedPredecessor(db, tx, request.EventId, body) is null)
            return null;
        using var command = seen
            ? Command(db, tx, "UPDATE transit SET transport_count=MIN(transport_count+1,2147483647) WHERE event_id=$event",
                ("$event", request.EventId.ToString("D")))
            : Command(db, tx, "INSERT INTO transit VALUES ($event,$handoff,$attempt,$key,$representation,1)",
                ("$event", request.EventId.ToString("D")), ("$handoff", request.HandoffId.ToString("D")),
                ("$attempt", request.AttemptId.ToString("D")), ("$key", request.IdempotencyKey), ("$representation", body));
        command.ExecuteNonQuery();
        tx.Commit();
        return new("2.0", "TRANSPORT_ACCEPTED", options.RouteId, request.HandoffId, request.EventId, request.AttemptId,
            slot.RepresentationSha256);
    }

    internal byte[]? CommitApplication() => CommitApplication(options.EventId);

    internal byte[]? CommitApplication(Guid eventId)
    {
        var slot = options.Slot(eventId);
        if (slot is null)
            return null;
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        using var prior = Command(db, tx, "SELECT receipt_id,receipt_digest,signed_receipt,representation FROM application WHERE event_id=$event",
            ("$event", eventId.ToString("D")));
        using (var saved = prior.ExecuteReader())
        {
            if (saved.Read())
            {
                var savedReceiptId = saved.GetString(0);
                var savedDigest = saved.GetString(1);
                var savedExact = (byte[])saved[2];
                var savedRepresentation = (byte[])saved[3];
                if (WireJson.Sha256(savedExact) != savedDigest || WireJson.Sha256(savedRepresentation) != slot.RepresentationSha256 ||
                    RelayTargetReceiptSubmissionV2.Decode(savedExact) is not { } savedWrapper ||
                    RelayTargetProof.Verify(savedWrapper, options.TargetSignerSha256, options.RelayCloudKeySha256, DateTimeOffset.UtcNow) is not
                        { } savedProof || savedProof.ApplicationReceiptId.ToString("D") != savedReceiptId ||
                    savedProof.TenantId != options.TenantId || savedProof.FacilityId != options.FacilityId ||
                    savedProof.RelayId != options.RelayId || savedProof.RouteId != options.RouteId ||
                    savedProof.DestinationId != options.DestinationId || savedProof.GrantEpoch != options.GrantEpoch ||
                    savedProof.EventId != eventId || savedProof.ResultId != options.ResultId ||
                    savedProof.Revision != slot.Revision || savedProof.RepresentationSha256 != slot.RepresentationSha256)
                    throw new InvalidDataException("The retained application receipt failed its pinned evidence check.");
                return savedExact;
            }
        }
        using var query = Command(db, tx, "SELECT handoff,attempt,idempotency,representation FROM transit WHERE event_id=$event",
            ("$event", eventId.ToString("D")));
        RelayTargetReceiptV2 receipt;
        PredecessorState? predecessor = null;
        byte[] representation;
        using (var row = query.ExecuteReader())
        {
            if (!row.Read())
                return null;
            var commitId = Guid.NewGuid();
            representation = (byte[])row[3];
            if (WireJson.Sha256(representation) != slot.RepresentationSha256)
                throw new InvalidDataException("The staged representation failed integrity verification.");
            receipt = new("2.0", options.TenantId, options.FacilityId, options.RelayId, options.RouteId, options.DestinationId,
                options.GrantEpoch, Guid.Parse(row.GetString(0)), eventId, options.ResultId, slot.Revision, slot.RepresentationSha256,
                Guid.Parse(row.GetString(1)), row.GetString(2), Guid.NewGuid(), "APPLICATION_CONFIRMED",
                $"synthetic:{commitId:D}", WireJson.Utc(DateTimeOffset.UtcNow));
        }
        if (slot.IsCorrection && (predecessor = ConfirmedPredecessor(db, tx, eventId, representation)) is null)
            return null;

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

        var exact = wrapper.Encode();
        using var commit = Command(db, tx, """
            INSERT INTO application (event_id,receipt_id,representation,signed_receipt,receipt_digest)
            VALUES ($event,$receipt,$body,$proof,$proofDigest);
            INSERT INTO logical_result_head (result_id,revision,event_id,representation_sha256,receipt_id,receipt_digest)
            VALUES ($result,$revision,$event,$representation,$receipt,$proofDigest)
            ON CONFLICT(result_id) DO UPDATE SET revision=excluded.revision,event_id=excluded.event_id,
                representation_sha256=excluded.representation_sha256,receipt_id=excluded.receipt_id,receipt_digest=excluded.receipt_digest
            WHERE logical_result_head.revision=$priorRevision AND logical_result_head.event_id=$priorEvent
                AND logical_result_head.representation_sha256=$priorRepresentation
                AND logical_result_head.receipt_id=$priorReceipt AND logical_result_head.receipt_digest=$priorProofDigest
            """, ("$event", eventId.ToString("D")), ("$receipt", receipt.ApplicationReceiptId.ToString("D")),
            ("$body", representation), ("$proof", exact), ("$proofDigest", WireJson.Sha256(exact)),
            ("$result", receipt.ResultId.ToString("D")), ("$revision", receipt.Revision),
            ("$representation", receipt.RepresentationSha256),
            ("$priorRevision", receipt.Revision - 1), ("$priorEvent", options.EventId.ToString("D")),
            ("$priorRepresentation", options.RepresentationSha256),
            ("$priorReceipt", predecessor?.ReceiptId ?? string.Empty),
            ("$priorProofDigest", predecessor?.ProofDigest ?? string.Empty));
        commit.ExecuteNonQuery();
        using var head = Command(db, tx, """
            SELECT revision,event_id,representation_sha256,receipt_id,receipt_digest
            FROM logical_result_head WHERE result_id=$result
            """, ("$result", receipt.ResultId.ToString("D")));
        using var headRow = head.ExecuteReader();
        if (!headRow.Read() || headRow.GetInt32(0) != receipt.Revision || headRow.GetString(1) != eventId.ToString("D") ||
            headRow.GetString(2) != receipt.RepresentationSha256 || headRow.GetString(3) != receipt.ApplicationReceiptId.ToString("D") ||
            headRow.GetString(4) != WireJson.Sha256(exact))
            return null;
        headRow.Close();
        tx.Commit();
        return exact;
    }

    internal ReceiverWorkspaceSnapshot ReadWorkspace(Guid eventId)
    {
        var slot = options.Slot(eventId);
        if (slot is null)
            return new(null, null, Guid.Empty, 0);
        using var db = Open();
        using var query = Command(db, null, """
            SELECT t.representation,a.receipt_id,a.receipt_digest,a.signed_receipt,a.representation
            FROM transit t LEFT JOIN application a USING (event_id) WHERE t.event_id=$event
            """, ("$event", eventId.ToString("D")));
        using var row = query.ExecuteReader();
        if (!row.Read())
            return new(null, null, eventId, slot.Revision);
        var body = (byte[])row[0];
        if (WireJson.Sha256(body) != slot.RepresentationSha256)
            throw new InvalidDataException("The staged workspace representation failed integrity verification.");
        var representation = JsonSerializer.Deserialize<CanonicalCaptureV2>(body, WireJson.Options);
        if (representation is not { Panel.Observations: not null } || representation.ResultId != options.ResultId ||
            representation.Revision != slot.Revision || (slot.IsCorrection && !ValidCorrection(representation, eventId)))
            throw new InvalidDataException("The workspace representation is outside the configured result.");
        if (row.IsDBNull(1))
            return new(representation, null, eventId, slot.Revision);

        var exact = (byte[])row[3];
        var receiptId = row.GetString(1);
        if (WireJson.Sha256(exact) != row.GetString(2) || !body.AsSpan().SequenceEqual((byte[])row[4]) ||
            RelayTargetReceiptSubmissionV2.Decode(exact) is not { } wrapper ||
            RelayTargetProof.Verify(wrapper, options.TargetSignerSha256, options.RelayCloudKeySha256, DateTimeOffset.UtcNow) is not
                { } receipt || !MatchesReceipt(receipt, eventId, slot) || receipt.ApplicationReceiptId.ToString("D") != receiptId)
            throw new InvalidDataException("The workspace application evidence failed integrity verification.");
        return new(representation, receiptId, eventId, slot.Revision);
    }

    internal byte[]? ReadReceipt(Guid eventId)
    {
        if (options.Slot(eventId) is null)
            return null;
        using var db = Open();
        using var read = Command(db, null, "SELECT signed_receipt,receipt_digest FROM application WHERE event_id=$event",
            ("$event", eventId.ToString("D")));
        using var row = read.ExecuteReader();
        if (!row.Read())
            return null;
        var exact = (byte[])row[0];
        var slot = options.Slot(eventId);
        return WireJson.Sha256(exact) == row.GetString(1) && slot is not null &&
            RelayTargetReceiptSubmissionV2.Decode(exact) is { } wrapper &&
            RelayTargetProof.Verify(wrapper, options.TargetSignerSha256, options.RelayCloudKeySha256, DateTimeOffset.UtcNow) is
                { } receipt && MatchesReceipt(receipt, eventId, slot)
            ? exact : throw new InvalidDataException("The receipt digest changed or the exact signer binding failed.");
    }

    private bool ValidCorrection(CanonicalCaptureV2 capture, Guid eventId) =>
        options.Correction is { } configured && eventId == configured.EventId && capture.Correction is { } correction &&
        capture.Source is { Status: "CORRECTED", Mode: "UNSOLICITED", CommandId: null } &&
        capture.Decision.Disposition == CanonicalCaptureEventV2.CorrectedDisposition &&
        correction.IsValidFor(options.ResultId, options.DestinationId) && correction.RouteId == options.RouteId &&
        correction.PredecessorEventId == options.EventId && correction.PredecessorResultId == options.ResultId &&
        correction.PredecessorRevision == 1 && correction.PredecessorRepresentationSha256 == options.RepresentationSha256;

    private bool MatchesReceipt(RelayTargetReceiptV2 receipt, Guid eventId, ReceiverEventSlot slot) =>
        receipt.TenantId == options.TenantId && receipt.FacilityId == options.FacilityId && receipt.RelayId == options.RelayId &&
        receipt.RouteId == options.RouteId && receipt.DestinationId == options.DestinationId && receipt.GrantEpoch == options.GrantEpoch &&
        receipt.EventId == eventId && receipt.ResultId == options.ResultId && receipt.Revision == slot.Revision &&
        receipt.RepresentationSha256 == slot.RepresentationSha256;

    private PredecessorState? ConfirmedPredecessor(SqliteConnection db, SqliteTransaction tx, Guid correctionEventId,
        byte[] correctionRepresentation)
    {
        var corrected = JsonSerializer.Deserialize<CanonicalCaptureV2>(correctionRepresentation, WireJson.Options);
        if (options.Correction is not { } correctionSlot || correctionEventId != correctionSlot.EventId ||
            corrected is not { Correction: { } lineage } || !ValidCorrection(corrected, correctionEventId))
            return null;

        using var query = Command(db, tx, """
            SELECT t.handoff,t.representation,a.receipt_id,a.receipt_digest,a.signed_receipt,a.representation
            FROM transit t JOIN application a USING(event_id) WHERE t.event_id=$event
            """, ("$event", options.EventId.ToString("D")));
        using var row = query.ExecuteReader();
        if (!row.Read())
            return null;
        var handoffId = row.GetString(0);
        var originalRepresentation = (byte[])row[1];
        var receiptId = row.GetString(2);
        var proofDigest = row.GetString(3);
        var exactProof = (byte[])row[4];
        var appliedRepresentation = (byte[])row[5];
        row.Close();
        var originalEvent = new CanonicalCaptureEventV2("2.0", options.EventId, options.DestinationId, "1",
            CanonicalCaptureEventV2.EligibleEventType, options.ResultId, 1, options.RepresentationSha256,
            CanonicalCaptureEventV2.PathFor(options.ResultId, 1), WireJson.Utc(DateTimeOffset.UtcNow));
        if (WireJson.Sha256(originalRepresentation) != options.RepresentationSha256 ||
            originalEvent.ReadEligibleRepresentation(originalRepresentation) is not { } original ||
            corrected.Context != original.Context || !originalRepresentation.AsSpan().SequenceEqual(appliedRepresentation) || WireJson.Sha256(exactProof) != proofDigest ||
            proofDigest != lineage.PredecessorApplicationEvidenceSha256 ||
            RelayTargetReceiptSubmissionV2.Decode(exactProof) is not { } wrapper ||
            RelayTargetProof.Verify(wrapper, options.TargetSignerSha256, options.RelayCloudKeySha256, DateTimeOffset.UtcNow) is not
                { } receipt || receipt.TenantId != options.TenantId || receipt.FacilityId != options.FacilityId ||
            receipt.RelayId != options.RelayId || receipt.RouteId != options.RouteId || receipt.DestinationId != options.DestinationId ||
            receipt.GrantEpoch != options.GrantEpoch || receipt.EventId != options.EventId || receipt.ResultId != options.ResultId ||
            receipt.Revision != 1 || receipt.RepresentationSha256 != options.RepresentationSha256 ||
            receipt.HandoffId.ToString("D") != handoffId || receipt.ApplicationReceiptId.ToString("D") != receiptId ||
            receipt.ApplicationReceiptId != lineage.PredecessorApplicationReceiptId ||
            receipt.HandoffId != lineage.PredecessorHandoffId || lineage.PredecessorEventId != options.EventId ||
            lineage.PredecessorResultId != options.ResultId || lineage.PredecessorRevision != 1 ||
            lineage.PredecessorRepresentationSha256 != options.RepresentationSha256)
            return null;

        using var seedHead = Command(db, tx, """
            INSERT OR IGNORE INTO logical_result_head (result_id,revision,event_id,representation_sha256,receipt_id,receipt_digest)
            VALUES ($result,1,$event,$representation,$receipt,$proof)
            """, ("$result", options.ResultId.ToString("D")), ("$event", options.EventId.ToString("D")),
            ("$representation", options.RepresentationSha256), ("$receipt", receiptId), ("$proof", proofDigest));
        seedHead.ExecuteNonQuery();
        using var head = Command(db, tx, """
            SELECT revision,event_id,representation_sha256,receipt_id,receipt_digest
            FROM logical_result_head WHERE result_id=$result
            """, ("$result", options.ResultId.ToString("D")));
        using var headRow = head.ExecuteReader();
        if (!headRow.Read() || headRow.GetInt32(0) != 1 || headRow.GetString(1) != options.EventId.ToString("D") ||
            headRow.GetString(2) != options.RepresentationSha256 || headRow.GetString(3) != receiptId ||
            headRow.GetString(4) != proofDigest)
            return null;
        return new PredecessorState(receiptId, proofDigest);
    }

    private sealed record PredecessorState(string ReceiptId, string ProofDigest);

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
            CREATE TABLE IF NOT EXISTS logical_result_head (result_id TEXT PRIMARY KEY,revision INTEGER NOT NULL,event_id TEXT NOT NULL,
                representation_sha256 TEXT NOT NULL,receipt_id TEXT NOT NULL,receipt_digest TEXT NOT NULL);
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

internal sealed record ReceiverWorkspaceSnapshot(CanonicalCaptureV2? Representation, string? ReceiptId, Guid EventId, int Revision);
