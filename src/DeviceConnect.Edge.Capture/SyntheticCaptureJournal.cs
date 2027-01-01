using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Edge.Capture;

public sealed record PendingCaptureEvidence(Guid? CommandId, CaptureEvidenceEnvelopeV2 Evidence);

public sealed record UnfinishedCaptureExecution(
    Guid CommandId, Guid DeviceSessionId, int? CloudExecutionVersion, bool HasDurableReceipt,
    Guid ExecutingEventId, Guid CompletionEventId, Guid UncertainEventId);

public sealed record CaptureExecutionCursor(string StartedAtUtc, Guid CommandId);

public sealed record CaptureExecutionRecoveryPage(
    IReadOnlyList<UnfinishedCaptureExecution> Executions, CaptureExecutionCursor? Next);

public enum CaptureExecutionDisposition
{
    Idle,
    Durable,
    AlreadyDurable,
    Held,
    Uncertain,
    Rejected,
}

public sealed record CaptureRunResult(
    CaptureExecutionDisposition State, string Code, PendingCaptureEvidence? Pending = null, int? ExecutionVersion = null);

internal sealed record LocalExecutionDecision(CaptureRunResult? Existing, Guid ExecutingEventId);

public sealed class SyntheticCaptureJournal : IDisposable
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int RecordOverhead = 768;

    private readonly string connectionString;
    private readonly string volume;
    private readonly string binding;
    private readonly long maxStoredBytes;
    private readonly long minimumFreeBytes;
    private readonly byte[] encryptionKey;
    private readonly byte[] indexKey;
    private bool disposed;

    public SyntheticCaptureJournal(string path, LaneIdentity lane, byte[] key,
        long maxStoredBytes = CaptureSpoolLimits.DefaultMaximumStoredBytes,
        long minimumFreeBytes = CaptureSpoolLimits.DefaultMinimumFreeBytes)
    {
        if (key is not { Length: 32 } || maxStoredBytes <= 0 || minimumFreeBytes < 0 || lane.Generation <= 0 ||
            lane.TenantId == Guid.Empty || lane.GatewayId == Guid.Empty || lane.AssignmentId == Guid.Empty ||
            lane.DeviceId == Guid.Empty || !WireJson.IsDigest(lane.ProfileLockSha256))
        {
            throw new ArgumentException("V2 synthetic evidence needs a valid scoped lane and protected key.");
        }

        Lane = lane;
        this.maxStoredBytes = maxStoredBytes;
        this.minimumFreeBytes = minimumFreeBytes;
        var fullPath = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
        volume = Path.GetPathRoot(fullPath)!;
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = fullPath, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false,
            ForeignKeys = true, DefaultTimeout = 2,
        }.ToString();
        binding = FormattableString.Invariant(
            $"dc-capture-v2|{lane.TenantId:D}|{lane.GatewayId:D}|{lane.AssignmentId:D}|{lane.Generation}|{lane.DeviceId:D}|{lane.ProfileLockSha256}");
        var salt = SHA256.HashData(Encoding.UTF8.GetBytes(binding));
        encryptionKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, salt, "dc-capture-data-v2"u8.ToArray());
        indexKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, salt, "dc-capture-index-v2"u8.ToArray());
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

    public static int OnDemandFrameReservationBytes { get; } = GetMaximumFrameCharge();

    public LaneIdentity Lane { get; }

    internal LocalExecutionDecision Begin(SignedCaptureV2 signed)
    {
        var serialized = JsonSerializer.SerializeToUtf8Bytes(signed, WireJson.Options);
        var commandId = signed.CommandId.ToString("D");
        var digest = WireJson.Sha256(serialized);
        try
        {
            using var db = Open();
            using var tx = db.BeginTransaction(deferred: false);
            using var lookup = Command(db, tx, """
                SELECT c.content_digest,c.executing_event_id,c.state,c.cloud_version,expired.command_id IS NOT NULL
                FROM command_intent c LEFT JOIN capture_expired_intent expired USING (command_id)
                WHERE c.command_id=$id
                """, ("$id", commandId));
            string? state = null;
            int? version = null;
            Guid executing;
            using (var row = lookup.ExecuteReader())
            {
                if (row.Read())
                {
                    if (row.GetString(0) != digest)
                    {
                        return new LocalExecutionDecision(new(CaptureExecutionDisposition.Rejected, "CAPTURE_COMMAND_CHANGED"), Guid.Empty);
                    }

                    if (row.GetBoolean(4))
                        return new LocalExecutionDecision(new(CaptureExecutionDisposition.Held, "CAPTURE_COMMAND_EXPIRED"), Guid.Empty);

                    executing = Guid.Parse(row.GetString(1));
                    state = row.GetString(2);
                    version = row.IsDBNull(3) ? null : row.GetInt32(3);
                }
                else
                {
                    executing = Guid.NewGuid();
                }
            }

            if (state is not null)
            {
                if (state is "EVIDENCE_DURABLE" or "COMPLETED")
                {
                    var evidence = FindForCommand(db, tx, signed.CommandId) ??
                        throw new InvalidDataException("Durable command evidence is unavailable.");
                    return new LocalExecutionDecision(new(CaptureExecutionDisposition.AlreadyDurable,
                        "CAPTURE_ALREADY_DURABLE", evidence, version), executing);
                }

                return new LocalExecutionDecision(new(CaptureExecutionDisposition.Uncertain,
                    "CAPTURE_EXECUTION_ALREADY_RECORDED", null, version), executing);
            }

            var secure = Protect(serialized, $"command|{commandId}");
            var cost = secure.Length + RecordOverhead;
            if (!Reserve(db, tx, cost + OnDemandFrameReservationBytes, null))
            {
                return new LocalExecutionDecision(new(CaptureExecutionDisposition.Held,
                    "CAPTURE_JOURNAL_STORAGE_UNAVAILABLE"), Guid.Empty);
            }

            using var insert = Command(db, tx, """
                INSERT INTO command_intent (command_id,session_id,content_digest,sealed_content,
                    executing_event_id,completion_event_id,uncertain_event_id,state,started_at)
                VALUES ($id,$session,$digest,$content,$executing,$complete,$uncertain,'EXECUTING',$at);
                INSERT INTO capture_frame_reservation(command_id,bytes) VALUES ($id,$reserved)
                """, ("$id", commandId), ("$session", signed.DeviceSessionId.ToString("D")), ("$digest", digest),
                ("$content", secure), ("$executing", executing.ToString("D")), ("$complete", Guid.NewGuid().ToString("D")),
                ("$uncertain", Guid.NewGuid().ToString("D")), ("$at", WireJson.Utc(DateTimeOffset.UtcNow)),
                ("$reserved", OnDemandFrameReservationBytes));
            insert.ExecuteNonQuery();
            tx.Commit();
            return new LocalExecutionDecision(null, executing);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(serialized);
        }
    }

    public bool ConfirmExecuting(Guid commandId, int version)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(version);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        using var update = Command(db, tx, """
            UPDATE command_intent SET cloud_version=$version
            WHERE command_id=$command AND state='EXECUTING' AND (cloud_version IS NULL OR cloud_version=$version)
                AND NOT EXISTS (SELECT 1 FROM capture_expired_intent WHERE command_id=$command)
            """, ("$command", commandId.ToString("D")), ("$version", version));
        var saved = update.ExecuteNonQuery() == 1;
        tx.Commit();
        return saved;
    }

    public IReadOnlyList<UnfinishedCaptureExecution> ReadUnfinishedExecutions() =>
        ReadUnfinishedPage(null, null, 64).Executions;

    public CaptureExecutionRecoveryPage ReadExecutionRecoveryPage(Guid activeSession, CaptureExecutionCursor? after)
    {
        if (activeSession == Guid.Empty)
            throw new ArgumentException("Recovery requires the active physical session.", nameof(activeSession));
        return ReadUnfinishedPage(activeSession, after, 8);
    }

    private CaptureExecutionRecoveryPage ReadUnfinishedPage(Guid? activeSession, CaptureExecutionCursor? after, int limit)
    {
        using var db = Open();
        using var query = Command(db, null, """
            SELECT c.command_id,c.session_id,c.cloud_version,f.receipt IS NOT NULL,
                c.executing_event_id,c.completion_event_id,c.uncertain_event_id,c.started_at
            FROM command_intent c LEFT JOIN acquisition f ON f.command_id=c.command_id
            WHERE c.state IN ('EXECUTING','EVIDENCE_DURABLE')
                AND NOT EXISTS (SELECT 1 FROM capture_expired_intent x WHERE x.command_id=c.command_id)
                AND ($session IS NULL OR c.session_id <> $session OR c.cloud_version IS NOT NULL)
                AND ($started IS NULL OR (c.started_at,c.command_id) > ($started,$command))
            ORDER BY c.started_at,c.command_id LIMIT $limit
            """, ("$session", activeSession?.ToString("D")), ("$started", after?.StartedAtUtc),
            ("$command", after?.CommandId.ToString("D")), ("$limit", limit));
        using var row = query.ExecuteReader();
        var executions = new List<UnfinishedCaptureExecution>(limit);
        string? lastStarted = null;
        while (row.Read())
        {
            executions.Add(new UnfinishedCaptureExecution(Guid.Parse(row.GetString(0)), Guid.Parse(row.GetString(1)),
                row.IsDBNull(2) ? null : row.GetInt32(2), row.GetBoolean(3), Guid.Parse(row.GetString(4)),
                Guid.Parse(row.GetString(5)), Guid.Parse(row.GetString(6))));
            lastStarted = row.GetString(7);
        }

        return new CaptureExecutionRecoveryPage(executions,
            executions.Count == limit ? new CaptureExecutionCursor(lastStarted!, executions[^1].CommandId) : null);
    }

    public bool RecordCompletion(Guid commandId) => Finish(commandId, "COMPLETED", requireReceipt: true);
    public bool RecordUncertain(Guid commandId) => Finish(commandId, "UNCERTAIN", requireReceipt: false);

    public bool RecordExpiredBeforeExecution(Guid commandId)
    {
        // A caller must first verify the cloud's exact ARMED-to-EXPIRED event.
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        using var expire = Command(db, tx, """
            INSERT INTO capture_expired_intent(command_id)
            SELECT command_id FROM command_intent WHERE command_id=$command
                AND state='EXECUTING' AND cloud_version IS NULL
                AND NOT EXISTS (SELECT 1 FROM acquisition WHERE command_id=$command)
            ON CONFLICT(command_id) DO UPDATE SET command_id=excluded.command_id
            """, ("$command", commandId.ToString("D")));
        var recorded = expire.ExecuteNonQuery() == 1;
        if (recorded)
            ReleaseFrameReservation(db, tx, commandId);
        tx.Commit();
        return recorded;
    }

    private bool Finish(Guid commandId, string state, bool requireReceipt)
    {
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        using var update = Command(db, tx, """
            UPDATE command_intent SET state=$target
            WHERE command_id=$command AND cloud_version IS NOT NULL AND
                (state=$target OR ($completion=1 AND state='EVIDENCE_DURABLE' AND EXISTS (
                    SELECT 1 FROM acquisition WHERE command_id=$command AND receipt IS NOT NULL))
                 OR ($completion=0 AND state='EXECUTING'))
            """, ("$target", state), ("$command", commandId.ToString("D")), ("$completion", requireReceipt ? 1 : 0));
        var changed = update.ExecuteNonQuery() == 1;
        if (changed)
            ReleaseFrameReservation(db, tx, commandId);
        tx.Commit();
        return changed;
    }

    internal PendingCaptureEvidence? FindReplay(ReferenceCaptureFrameV2 frame, byte[] exact)
    {
        using var db = Open();
        var row = ReadForSource(db, null, frame.SourceMessageId);
        return row is not null && row.Evidence.PayloadBase64 == Convert.ToBase64String(exact) ? row : null;
    }

    internal CaptureRunResult Capture(ReferenceCaptureFrameV2 frame, byte[] exact, DateTimeOffset observed)
    {
        if (ReferenceCaptureFrameV2.Parse(exact) != frame)
        {
            throw new ArgumentException("An acquisition must use its original frame.");
        }

        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        if (ReadForSource(db, tx, frame.SourceMessageId) is { } existing)
        {
            return existing.Evidence.PayloadBase64 == Convert.ToBase64String(exact)
                ? new CaptureRunResult(CaptureExecutionDisposition.AlreadyDurable, "CAPTURE_ALREADY_DURABLE", existing)
                : new CaptureRunResult(CaptureExecutionDisposition.Held, "CAPTURE_SOURCE_COLLISION");
        }

        int? executionVersion = null;
        if (frame.CommandId is { } commandId)
        {
            using var authority = Command(db, tx, """
                SELECT sealed_content,cloud_version FROM command_intent WHERE command_id=$command AND session_id=$session
                    AND state='EXECUTING' AND cloud_version IS NOT NULL
                """, ("$command", commandId.ToString("D")), ("$session", frame.DeviceSessionId.ToString("D")));
            using var read = authority.ExecuteReader();
            if (!read.Read())
            {
                return new CaptureRunResult(CaptureExecutionDisposition.Held, "CAPTURE_COMMAND_NOT_EXECUTING");
            }

            var original = Unseal<SignedCaptureV2>((byte[])read[0], $"command|{commandId:D}");
            if (!ReferenceAcquireV2.From(original).Matches(frame))
            {
                return new CaptureRunResult(CaptureExecutionDisposition.Held, "CAPTURE_ORIGINAL_BINDING_MISMATCH");
            }

            executionVersion = read.GetInt32(1);
        }

        using var head = Command(db, tx, "SELECT sequence FROM capture_state WHERE id=1");
        var current = Convert.ToInt64(head.ExecuteScalar(), CultureInfo.InvariantCulture);
        if (current >= long.MaxValue - 1)
        {
            return new CaptureRunResult(CaptureExecutionDisposition.Held, "CAPTURE_SEQUENCE_EXHAUSTED");
        }

        var sequence = current + 1;
        var rawId = Guid.NewGuid();
        var sample = new CaptureEvidenceEnvelopeV2("2.0", frame.DeviceSessionId.ToString("D"),
            frame.ContextId.ToString("D"), frame.IssuanceId.ToString("D"), frame.ContextVersion, frame.CorrelationSha256,
            rawId.ToString("D"), Lane.AssignmentId.ToString("D"), Lane.Generation.ToString(CultureInfo.InvariantCulture),
            sequence.ToString(CultureInfo.InvariantCulture), Lane.DeviceId.ToString("D"), Lane.GatewayId.ToString("D"),
            Lane.ProfileLockSha256, WireJson.Utc(observed), exact.Length, WireJson.Sha256(exact), Convert.ToBase64String(exact));
        var plain = JsonSerializer.SerializeToUtf8Bytes(sample, WireJson.Options);
        byte[] sealedEvidence;
        try
        {
            sealedEvidence = Protect(plain, $"frame|{rawId:D}|{sequence.ToString(CultureInfo.InvariantCulture)}|{frame.CommandId:D}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        if (frame.CommandId is { } reservedFor)
            ReleaseFrameReservation(db, tx, reservedFor);
        if (!Reserve(db, tx, sealedEvidence.Length + RecordOverhead, sequence))
        {
            return new CaptureRunResult(CaptureExecutionDisposition.Held, "CAPTURE_JOURNAL_STORAGE_UNAVAILABLE");
        }

        using var write = Command(db, tx, """
            INSERT INTO acquisition (sequence,raw_id,command_id,source_index,byte_length,received_at,sealed_evidence)
            VALUES ($sequence,$raw,$command,$source,$size,$at,$evidence)
            """, ("$sequence", sequence), ("$raw", sample.RawId), ("$command", frame.CommandId?.ToString("D")),
            ("$source", SourceIndex(frame.SourceMessageId)), ("$size", sample.ByteLength),
            ("$at", sample.ReceivedAtUtc), ("$evidence", sealedEvidence));
        write.ExecuteNonQuery();
        if (frame.CommandId is { } bound)
        {
            using var mark = Command(db, tx, "UPDATE command_intent SET state='EVIDENCE_DURABLE' WHERE command_id=$command",
                ("$command", bound.ToString("D")));
            mark.ExecuteNonQuery();
        }

        tx.Commit();
        return new CaptureRunResult(CaptureExecutionDisposition.Durable, "CAPTURE_FRAME_DURABLE",
            new(frame.CommandId, sample), executionVersion);
    }

    internal bool Hold(byte[] exact, Guid session, string issue)
    {
        if (exact.Length is < 1 or > ReferenceCaptureFrameV2.MaximumBytes || session == Guid.Empty || issue.Length is < 1 or > 64)
        {
            return false;
        }

        var digest = WireJson.Sha256(exact);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        using var known = Command(db, tx, "SELECT 1 FROM capture_hold WHERE session_id=$session AND reason=$reason AND digest=$digest",
            ("$session", session.ToString("D")), ("$reason", issue), ("$digest", digest));
        if (known.ExecuteScalar() is not null)
        {
            return true;
        }

        var id = Guid.NewGuid();
        var sealedBytes = Protect(exact, $"hold|{id:D}|{session:D}|{issue}");
        if (!Reserve(db, tx, sealedBytes.Length + RecordOverhead, null))
        {
            return false;
        }

        using var insert = Command(db, tx, """
            INSERT INTO capture_hold (hold_id,session_id,reason,digest,sealed_evidence,observed_at)
            VALUES ($id,$session,$reason,$digest,$bytes,$now)
            """, ("$id", id.ToString("D")), ("$session", session.ToString("D")), ("$reason", issue),
            ("$digest", digest), ("$bytes", sealedBytes), ("$now", WireJson.Utc(DateTimeOffset.UtcNow)));
        insert.ExecuteNonQuery();
        tx.Commit();
        return true;
    }

    public PendingCaptureEvidence? ReadPending()
    {
        using var db = Open();
        using var query = Command(db, null, EvidenceColumns + " WHERE receipt IS NULL ORDER BY sequence LIMIT 1");
        using var row = query.ExecuteReader();
        return row.Read() ? DecodeEvidence(row) : null;
    }

    public bool RecordReceipt(CaptureEvidenceReceiptV2 receipt)
    {
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        using var find = Command(db, tx, EvidenceColumns + " WHERE raw_id=$raw", ("$raw", receipt.RawId));
        PendingCaptureEvidence evidence;
        string? prior;
        using (var row = find.ExecuteReader())
        {
            if (!row.Read())
            {
                return false;
            }

            evidence = DecodeEvidence(row);
            prior = row.IsDBNull(4) ? null : row.GetString(4);
        }

        if (!receipt.Matches(evidence.Evidence, evidence.CommandId))
        {
            return false;
        }

        if (prior is not null)
        {
            return JsonSerializer.Deserialize<CaptureEvidenceReceiptV2>(prior, WireJson.Options) == receipt;
        }

        using var update = Command(db, tx, """
            UPDATE acquisition SET receipt=$receipt,receipt_at=$at
            WHERE raw_id=$raw AND receipt IS NULL AND sequence=(SELECT MIN(sequence) FROM acquisition WHERE receipt IS NULL)
            """, ("$receipt", JsonSerializer.Serialize(receipt, WireJson.Options)), ("$raw", receipt.RawId),
            ("$at", WireJson.Utc(DateTimeOffset.UtcNow)));
        var recorded = update.ExecuteNonQuery() == 1;
        tx.Commit();
        return recorded;
    }

    public bool HasUnsettledWork()
    {
        using var db = Open();
        using var query = Command(db, null, """
            SELECT EXISTS(SELECT 1 FROM acquisition WHERE receipt IS NULL) OR
                EXISTS(SELECT 1 FROM command_intent c WHERE state IN ('EXECUTING','EVIDENCE_DURABLE')
                    AND NOT EXISTS (SELECT 1 FROM capture_expired_intent x WHERE x.command_id=c.command_id))
            """);
        return query.ExecuteScalar() is not 0L;
    }

    public JournalStatus GetStatus()
    {
        using var db = Open();
        using var status = Command(db, null, """
            SELECT COUNT(*),COALESCE(SUM(byte_length),0),MIN(received_at),
                (SELECT MAX(receipt_at) FROM acquisition),(SELECT storage_cost FROM capture_state WHERE id=1),
                (SELECT COUNT(*) FROM command_intent c WHERE state IN ('EXECUTING','EVIDENCE_DURABLE')
                    AND NOT EXISTS (SELECT 1 FROM capture_expired_intent x WHERE x.command_id=c.command_id)),
                (SELECT COUNT(*) FROM command_intent WHERE state='UNCERTAIN'),
                (SELECT COUNT(*) FROM capture_hold)
            FROM acquisition WHERE receipt IS NULL
            """);
        using var row = status.ExecuteReader();
        row.Read();
        var capacity = Math.Max(0, Math.Min(maxStoredBytes - row.GetInt64(4), new DriveInfo(volume).AvailableFreeSpace - minimumFreeBytes));
        long? oldest = row.IsDBNull(2) ? null : Math.Max(0, (long)(DateTimeOffset.UtcNow -
            DateTimeOffset.Parse(row.GetString(2), CultureInfo.InvariantCulture)).TotalSeconds);
        return new JournalStatus(row.GetInt64(0), row.GetInt64(1), oldest, capacity,
            row.IsDBNull(3) ? null : row.GetString(3), null)
        {
            CaptureAttention = new CaptureJournalAttention(row.GetInt64(5), row.GetInt64(6), row.GetInt64(7)),
        };
    }

    public string CaptureCheckpointSha256(CancellationToken cancellationToken)
    {
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: true);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        AppendText("device-connect-capture-journal-checkpoint-v1");
        AppendRows("capture_state", "SELECT id,scope_hmac,sequence,storage_cost FROM capture_state ORDER BY id");
        AppendRows("command_intent", """
            SELECT command_id,session_id,content_digest,sealed_content,cloud_version,executing_event_id,
                completion_event_id,uncertain_event_id,state,started_at FROM command_intent ORDER BY command_id
            """);
        AppendRows("acquisition", """
            SELECT sequence,raw_id,command_id,source_index,byte_length,received_at,sealed_evidence,receipt,receipt_at
            FROM acquisition ORDER BY sequence
            """);
        AppendRows("capture_hold", """
            SELECT hold_id,session_id,reason,digest,sealed_evidence,observed_at FROM capture_hold ORDER BY hold_id
            """);
        AppendRows("capture_frame_reservation", "SELECT command_id,bytes FROM capture_frame_reservation ORDER BY command_id");
        AppendRows("capture_expired_intent", "SELECT command_id FROM capture_expired_intent ORDER BY command_id");
        return Convert.ToHexStringLower(hash.GetHashAndReset());

        void AppendRows(string source, string sql)
        {
            cancellationToken.ThrowIfCancellationRequested();
            AppendText(source);
            using var command = Command(db, tx, sql);
            using var rows = command.ExecuteReader();
            while (rows.Read())
            {
                cancellationToken.ThrowIfCancellationRequested();
                hash.AppendData([1]);
                for (var column = 0; column < rows.FieldCount; column++)
                {
                    switch (rows.GetValue(column))
                    {
                        case DBNull:
                            hash.AppendData([0]);
                            break;
                        case long value:
                            hash.AppendData([1]);
                            AppendText(value.ToString(CultureInfo.InvariantCulture));
                            break;
                        case string value:
                            hash.AppendData([2]);
                            AppendText(value);
                            break;
                        case byte[] value:
                            hash.AppendData([3]);
                            AppendBytes(value);
                            break;
                        default:
                            throw new InvalidDataException("Unexpected capture journal column type.");
                    }
                }
            }
            hash.AppendData([0]);
        }

        void AppendText(string value) => AppendBytes(Encoding.UTF8.GetBytes(value));

        void AppendBytes(byte[] value)
        {
            Span<byte> length = stackalloc byte[sizeof(int)];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(length, value.Length);
            hash.AppendData(length);
            hash.AppendData(value);
        }
    }

    private PendingCaptureEvidence? FindForCommand(SqliteConnection db, SqliteTransaction tx, Guid command)
    {
        using var query = Command(db, tx, EvidenceColumns + " WHERE command_id=$command", ("$command", command.ToString("D")));
        using var row = query.ExecuteReader();
        return row.Read() ? DecodeEvidence(row) : null;
    }

    private PendingCaptureEvidence? ReadForSource(SqliteConnection db, SqliteTransaction? tx, string source)
    {
        using var query = Command(db, tx, EvidenceColumns + " WHERE source_index=$source", ("$source", SourceIndex(source)));
        using var row = query.ExecuteReader();
        return row.Read() ? DecodeEvidence(row) : null;
    }

    private const string EvidenceColumns = "SELECT sequence,raw_id,command_id,sealed_evidence,receipt FROM acquisition";

    private PendingCaptureEvidence DecodeEvidence(SqliteDataReader row)
    {
        var sequence = row.GetInt64(0).ToString(CultureInfo.InvariantCulture);
        var raw = row.GetString(1);
        Guid? command = row.IsDBNull(2) ? null : Guid.Parse(row.GetString(2));
        var sample = Unseal<CaptureEvidenceEnvelopeV2>((byte[])row[3], $"frame|{raw}|{sequence}|{command:D}");
        if (sample.RawId != raw || sample.Sequence != sequence)
        {
            throw new CryptographicException("The protected acquisition does not match its journal identity.");
        }

        _ = sample.Decode(command);
        return new PendingCaptureEvidence(command, sample);
    }

    private byte[] SourceIndex(string id) => HMACSHA256.HashData(indexKey, Encoding.ASCII.GetBytes(id));

    private static int GetMaximumFrameCharge()
    {
        var id = Guid.Empty.ToString("D");
        var counter = long.MaxValue.ToString(CultureInfo.InvariantCulture);
        var digest = new string('a', 64);
        var size = ReferenceCaptureFrameV2.MaximumBytes;
        // '+' can require JSON escaping. Size the serialized envelope with a worst-case base64 field.
        var base64 = new string('+', 4 * ((size + 2) / 3));
        var envelope = new CaptureEvidenceEnvelopeV2("2.0", id, id, id, int.MaxValue, digest,
            id, id, counter, counter, id, id, digest, WireJson.Utc(DateTimeOffset.UnixEpoch), size, digest, base64);
        return JsonSerializer.SerializeToUtf8Bytes(envelope, WireJson.Options).Length + 1 + NonceSize + TagSize + RecordOverhead;
    }

    private static void ReleaseFrameReservation(SqliteConnection db, SqliteTransaction tx, Guid commandId)
    {
        using var release = Command(db, tx, "DELETE FROM capture_frame_reservation WHERE command_id=$command RETURNING bytes",
            ("$command", commandId.ToString("D")));
        if (release.ExecuteScalar() is not long bytes)
            return; // Existing journals can contain intents created before frame reservations were recorded.

        using var credit = Command(db, tx, """
            UPDATE capture_state SET storage_cost=storage_cost-$bytes WHERE id=1 AND storage_cost >= $bytes
            """, ("$bytes", bytes));
        if (credit.ExecuteNonQuery() != 1)
            throw new InvalidDataException("The V2 capture frame reservation could not be reconciled.");
    }

    private bool Reserve(SqliteConnection db, SqliteTransaction tx, int bytes, long? sequence)
    {
        if (new DriveInfo(volume).AvailableFreeSpace - minimumFreeBytes < bytes)
        {
            return false;
        }

        using var command = Command(db, tx, """
            UPDATE capture_state SET storage_cost=storage_cost+$charge,sequence=COALESCE($sequence,sequence)
            WHERE id=1 AND storage_cost<=$limit-$charge
            """, ("$charge", bytes), ("$limit", maxStoredBytes), ("$sequence", sequence));
        return command.ExecuteNonQuery() == 1;
    }

    private void Initialize()
    {
        using var db = Open();
        using var wal = Command(db, null, "PRAGMA journal_mode=WAL");
        if (!string.Equals(wal.ExecuteScalar() as string, "wal", StringComparison.OrdinalIgnoreCase))
        {
            throw new IOException("V2 capture journal WAL mode is unavailable.");
        }

        using var tx = db.BeginTransaction(deferred: false);
        using var incompatible = Command(db, tx, "SELECT 1 FROM sqlite_master WHERE name='journal_state' AND type='table'");
        if (incompatible.ExecuteScalar() is not null)
        {
            throw new InvalidDataException("A V2 acquisition journal cannot use a V1 spool path.");
        }

        using var schema = Command(db, tx, """
            CREATE TABLE IF NOT EXISTS capture_state (
                id INTEGER PRIMARY KEY CHECK (id=1),scope_hmac BLOB NOT NULL,sequence INTEGER NOT NULL DEFAULT 0,
                storage_cost INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS command_intent (
                command_id TEXT PRIMARY KEY,session_id TEXT NOT NULL,content_digest TEXT NOT NULL,sealed_content BLOB NOT NULL,
                cloud_version INTEGER,executing_event_id TEXT NOT NULL,completion_event_id TEXT NOT NULL,uncertain_event_id TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('EXECUTING','EVIDENCE_DURABLE','COMPLETED','UNCERTAIN')),started_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS capture_frame_reservation (
                command_id TEXT PRIMARY KEY REFERENCES command_intent(command_id),
                bytes INTEGER NOT NULL CHECK (bytes>0)
            );
            CREATE TABLE IF NOT EXISTS capture_expired_intent (
                command_id TEXT PRIMARY KEY REFERENCES command_intent(command_id)
            );
            CREATE INDEX IF NOT EXISTS unfinished_capture_intent ON command_intent (started_at,command_id)
                WHERE state IN ('EXECUTING','EVIDENCE_DURABLE');
            CREATE INDEX IF NOT EXISTS uncertain_capture_intent ON command_intent (command_id) WHERE state='UNCERTAIN';
            CREATE TABLE IF NOT EXISTS acquisition (
                sequence INTEGER PRIMARY KEY CHECK (sequence>0),raw_id TEXT NOT NULL UNIQUE,
                command_id TEXT UNIQUE REFERENCES command_intent(command_id),source_index BLOB NOT NULL UNIQUE,
                byte_length INTEGER NOT NULL,received_at TEXT NOT NULL,sealed_evidence BLOB NOT NULL,receipt TEXT,receipt_at TEXT
            );
            CREATE INDEX IF NOT EXISTS pending_capture_acquisition ON acquisition (sequence) WHERE receipt IS NULL;
            CREATE TABLE IF NOT EXISTS capture_hold (
                hold_id TEXT PRIMARY KEY,session_id TEXT NOT NULL,reason TEXT NOT NULL,digest TEXT NOT NULL,
                sealed_evidence BLOB NOT NULL,observed_at TEXT NOT NULL,UNIQUE(session_id,reason,digest)
            );
            """);
        schema.ExecuteNonQuery();
        var known = HMACSHA256.HashData(indexKey, Encoding.UTF8.GetBytes(binding));
        using var scope = Command(db, tx, "SELECT scope_hmac FROM capture_state WHERE id=1");
        if (scope.ExecuteScalar() is byte[] stored)
        {
            if (!CryptographicOperations.FixedTimeEquals(stored, known))
            {
                throw new CryptographicException("The configured V2 lane or protected key differs from this journal.");
            }
        }
        else
        {
            using var seed = Command(db, tx, "INSERT INTO capture_state(id,scope_hmac) VALUES (1,$check)", ("$check", known));
            seed.ExecuteNonQuery();
        }

        tx.Commit();
    }

    private SqliteConnection Open()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        var connection = new SqliteConnection(connectionString);
        try
        {
            connection.Open();
            using var synchronous = Command(connection, null, "PRAGMA synchronous=FULL");
            synchronous.ExecuteNonQuery();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private static SqliteCommand Command(SqliteConnection db, SqliteTransaction? tx, string sql, params (string, object?)[] args)
    {
        var result = db.CreateCommand();
        result.Transaction = tx;
        result.CommandText = sql;
        foreach (var (name, value) in args)
        {
            result.Parameters.AddWithValue(name, value ?? DBNull.Value);
        }

        return result;
    }

    private byte[] Protect(ReadOnlySpan<byte> bytes, string context)
    {
        var result = new byte[1 + NonceSize + TagSize + bytes.Length];
        result[0] = 1;
        var nonce = result.AsSpan(1, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        using var seal = new AesGcm(encryptionKey, TagSize);
        seal.Encrypt(nonce, bytes, result.AsSpan(1 + NonceSize + TagSize), result.AsSpan(1 + NonceSize, TagSize),
            Encoding.UTF8.GetBytes($"{binding}|{context}|1"));
        return result;
    }

    private T Unseal<T>(byte[] secured, string context)
    {
        if (secured.Length <= 1 + NonceSize + TagSize || secured[0] != 1)
        {
            throw new CryptographicException("Invalid V2 journal evidence format.");
        }

        var raw = new byte[secured.Length - 1 - NonceSize - TagSize];
        try
        {
            using var seal = new AesGcm(encryptionKey, TagSize);
            seal.Decrypt(secured.AsSpan(1, NonceSize), secured.AsSpan(1 + NonceSize + TagSize),
                secured.AsSpan(1 + NonceSize, TagSize), raw, Encoding.UTF8.GetBytes($"{binding}|{context}|1"));
            return JsonSerializer.Deserialize<T>(raw, WireJson.Options) ??
                throw new InvalidDataException("Missing protected V2 journal evidence.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    public void Dispose()
    {
        if (!disposed)
        {
            disposed = true;
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(indexKey);
        }
    }
}
