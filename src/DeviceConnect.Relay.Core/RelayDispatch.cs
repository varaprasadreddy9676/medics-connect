using System.Security.Cryptography;
using System.Text.Json;
using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Relay.Core;

public sealed partial class RelayInbox
{
    private const int MaximumAttempts = 8;
    private static readonly TimeSpan ApplicationWait = TimeSpan.FromMinutes(15);
    private const string NoPreparedSend = "UNSENT_CLAIM_EXPIRED";
    private const string UnknownOutcome = "TARGET_OUTCOME_UNKNOWN";

    public RelaySendClaim? ClaimNext(TimeSpan? lease = null)
    {
        var duration = lease ?? TimeSpan.FromSeconds(30);
        if (duration < TimeSpan.FromSeconds(2) || duration > TimeSpan.FromMinutes(2))
            throw new ArgumentOutOfRangeException(nameof(lease));

        var now = clock.GetUtcNow();
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        RefreshAbandoned(db, tx, now.ToUnixTimeMilliseconds());

        using var next = Command(db, tx, """
            SELECT i.event_id,i.result_id,i.revision,i.idempotency_key,i.predecessor_event_id,
                i.predecessor_handoff_id,i.predecessor_application_receipt_id,i.predecessor_cloud_acceptance_id,
                i.predecessor_application_evidence_sha256,p.application_evidence,p.application_notification
            FROM relay_inbox_event i
            LEFT JOIN relay_inbox_event p ON p.event_id=i.predecessor_event_id
            WHERE i.state=$ready AND i.cloud_handoff IS NOT NULL AND i.due_at_ms<=$now
                AND i.attempt_count<$attempts
                AND (i.revision=1 OR EXISTS(SELECT 1 FROM relay_inbox_event p
                    WHERE p.event_id=i.predecessor_event_id AND p.cursor<i.cursor AND p.result_id=i.result_id AND p.revision=i.revision-1
                        AND p.handoff_id=i.predecessor_handoff_id AND p.cloud_handoff IS NOT NULL
                        AND p.state=$completed AND p.application_receipt_id=i.predecessor_application_receipt_id
                        AND p.application_digest=i.predecessor_application_evidence_sha256
                        AND p.application_evidence IS NOT NULL AND p.application_notification IS NOT NULL))
            ORDER BY i.cursor LIMIT 1
            """, ("$ready", RelayEventState.Ready), ("$now", now.ToUnixTimeMilliseconds()), ("$attempts", MaximumAttempts),
            ("$completed", RelayEventState.ApplicationConfirmed));
        RelaySendClaim? claim;
        Guid? predecessorEventId = null;
        Guid? predecessorHandoffId = null;
        Guid? predecessorReceiptId = null;
        Guid? predecessorAcceptanceId = null;
        string? predecessorEvidenceDigest = null;
        byte[]? predecessorEvidence = null;
        byte[]? predecessorAcceptance = null;
        using (var row = next.ExecuteReader())
        {
            if (row.Read())
            {
                claim = new RelaySendClaim(Guid.Parse(row.GetString(0)), Guid.NewGuid(), row.GetString(3),
                    Guid.Parse(row.GetString(1)), row.GetInt32(2), now.Add(duration));
                if (claim.Revision > 1)
                {
                    if (row.IsDBNull(4) || row.IsDBNull(5) || row.IsDBNull(6) || row.IsDBNull(7) ||
                        row.IsDBNull(8) || row.IsDBNull(9) || row.IsDBNull(10))
                        return null;
                    predecessorEventId = Guid.Parse(row.GetString(4));
                    predecessorHandoffId = Guid.Parse(row.GetString(5));
                    predecessorReceiptId = Guid.Parse(row.GetString(6));
                    predecessorAcceptanceId = Guid.Parse(row.GetString(7));
                    predecessorEvidenceDigest = row.GetString(8);
                    predecessorEvidence = (byte[])row[9];
                    predecessorAcceptance = (byte[])row[10];
                }
            }
            else claim = null;
        }
        if (claim is { Revision: > 1 } && !HasVerifiedCorrectionPredecessor(claim.ResultId, claim.Revision,
            predecessorEventId!.Value, predecessorHandoffId!.Value, predecessorReceiptId!.Value,
            predecessorAcceptanceId!.Value, predecessorEvidenceDigest!, predecessorEvidence!, predecessorAcceptance!))
            return null;
        if (claim is not null)
        {
            using var save = Command(db, tx, """
                UPDATE relay_inbox_event SET state=$claimed,attempt_id=$attempt,
                    expires_at_ms=$expires,reason=NULL WHERE event_id=$event
                """, ("$claimed", RelayEventState.Claimed), ("$attempt", claim.AttemptId.ToString("D")),
                ("$event", claim.EventId.ToString("D")), ("$expires", claim.ExpiresAtUtc.ToUnixTimeMilliseconds()));
            save.ExecuteNonQuery();
            RecordTransition(db, tx, claim.EventId, claim.AttemptId, RelayEventState.Claimed, null);
        }

        tx.Commit();
        return claim;
    }

    private bool HasVerifiedCorrectionPredecessor(Guid resultId, int revision, Guid eventId, Guid handoffId,
        Guid receiptId, Guid cloudAcceptanceId, string evidenceDigest, byte[] archivedEvidence,
        byte[] archivedAcceptance)
    {
        try
        {
            var notice = ReadProtected<RelayApplicationNotice>(archivedEvidence, eventId, "application-evidence");
            var acceptance = ReadProtected<RelayCloudApplicationAcceptanceV2>(archivedAcceptance, eventId, "cloud-application");
            var reverified = verifier.Verify(Binding, notice.ExactAuthenticatedEvidence);
            return notice.Evidence is { Outcome: "APPLICATION_CONFIRMED" } evidence && reverified == evidence && evidence.Binding == Binding &&
                evidence.EventId == eventId && evidence.ResultId == resultId && evidence.Revision == revision - 1 &&
                evidence.ApplicationReceiptId == receiptId && notice.AuthenticatedEvidenceSha256 == evidenceDigest &&
                WireJson.Sha256(notice.ExactAuthenticatedEvidence) == evidenceDigest &&
                acceptance is { SchemaVersion: "2.0" } && acceptance.Binding == Binding && acceptance.EventId == eventId &&
                acceptance.ApplicationReceiptId == receiptId && acceptance.CloudAcceptanceId == cloudAcceptanceId &&
                acceptance.AuthenticatedEvidenceSha256 == evidenceDigest && WireJson.IsUtc(acceptance.CloudAcceptedAtUtc);
        }
        catch (Exception error) when (error is CryptographicException or JsonException or FormatException)
        {
            return false;
        }
    }

    public RelaySendIntent? PrepareSend(RelaySendClaim claim)
    {
        ArgumentNullException.ThrowIfNull(claim);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        var row = ReadClaim(db, tx, claim);
        var now = clock.GetUtcNow().ToUnixTimeMilliseconds();
        if (row is not { State: RelayEventState.Claimed, Attempts: < MaximumAttempts } || row.ExpiresAt <= now)
            return null;

        var eventBytes = Unprotect(row.Event, claim.EventId, "event");
        var representation = Unprotect(row.Representation, claim.EventId, "revision");
        var item = JsonSerializer.Deserialize<CanonicalCaptureEventV2>(eventBytes, WireJson.Options);
        if (item is null || !item.IsDeliverableFor(Binding.DestinationId) || item.EventId != claim.EventId ||
            WireJson.Sha256(eventBytes) != row.EventDigest || item.ReadDeliverableRepresentation(representation) is null)
        {
            CryptographicOperations.ZeroMemory(eventBytes);
            CryptographicOperations.ZeroMemory(representation);
            throw new CryptographicException("The relay send intent does not match its encrypted immutable event.");
        }

        using var attempt = Command(db, tx, """
            UPDATE relay_inbox_event SET attempt_count=attempt_count+1 WHERE event_id=$event AND attempt_id=$attempt
            """, ("$event", claim.EventId.ToString("D")), ("$attempt", claim.AttemptId.ToString("D")));
        attempt.ExecuteNonQuery();
        Move(db, tx, claim, RelayEventState.SendIntentRecorded, null);
        tx.Commit();
        return new RelaySendIntent(claim, item, eventBytes, representation);
    }

    public bool ReleaseUnsent(RelaySendClaim claim)
    {
        ArgumentNullException.ThrowIfNull(claim);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        var row = ReadClaim(db, tx, claim);
        if (row is not { State: RelayEventState.Claimed } || row.ExpiresAt <= clock.GetUtcNow().ToUnixTimeMilliseconds())
            return false;
        Move(db, tx, claim, RelayEventState.Ready, "TARGET_SEND_NOT_STARTED", DelayAfter(row.Attempts));
        tx.Commit();
        return true;
    }

    public bool RecordTransportAccepted(RelaySendClaim claim) =>
        CompleteTransport(claim, RelayEventState.TransportAccepted, "APPLICATION_CONFIRMATION_PENDING");

    public bool RecordUncertain(RelaySendClaim claim) => CompleteTransport(claim, RelayEventState.Uncertain, UnknownOutcome);

    public void RecoverExpiredClaims()
    {
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        RefreshAbandoned(db, tx, clock.GetUtcNow().ToUnixTimeMilliseconds());
        tx.Commit();
    }

    public IReadOnlyList<RelayReconciliationWork> ReadReconciliationWork(int limit = 16)
    {
        if (limit is < 1 or > 64)
            throw new ArgumentOutOfRangeException(nameof(limit));
        using var db = Open();
        using var query = Command(db, null, """
            SELECT event_id,attempt_id,idempotency_key,result_id,revision,expires_at_ms,state,reason
            FROM relay_inbox_event WHERE state IN ($transport,$uncertain) ORDER BY cursor LIMIT $limit
            """, ("$transport", RelayEventState.TransportAccepted), ("$uncertain", RelayEventState.Uncertain), ("$limit", limit));
        using var row = query.ExecuteReader();
        var results = new List<RelayReconciliationWork>();
        while (row.Read())
            results.Add(new RelayReconciliationWork(new RelaySendClaim(Guid.Parse(row.GetString(0)), Guid.Parse(row.GetString(1)),
                row.GetString(2), Guid.Parse(row.GetString(3)), row.GetInt32(4), DateTimeOffset.FromUnixTimeMilliseconds(row.GetInt64(5))),
                (RelayEventState)row.GetInt32(6), row.IsDBNull(7) ? null : row.GetString(7)));
        return results;
    }

    public RelayEventStatus? ReadStatus(Guid eventId)
    {
        using var db = Open();
        using var query = Command(db, null, """
            SELECT state,attempt_count,reason FROM relay_inbox_event WHERE event_id=$event
            """, ("$event", eventId.ToString("D")));
        using var row = query.ExecuteReader();
        return row.Read() ? new RelayEventStatus((RelayEventState)row.GetInt32(0), row.GetInt32(1),
            row.IsDBNull(2) ? null : row.GetString(2)) : null;
    }

    public bool RecordApplicationEvidence(ReadOnlySpan<byte> exactEvidence)
    {
        if (exactEvidence.Length is < 1 or > RelayWire.MaxApplicationEvidenceBytes)
            return false;
        var authenticated = exactEvidence.ToArray();
        var evidence = verifier.Verify(Binding, authenticated);
        if (evidence is not { SchemaVersion: "2.0", Outcome: "APPLICATION_CONFIRMED" or "APPLICATION_REJECTED" } ||
            evidence.Binding != Binding || evidence.EventId == Guid.Empty || evidence.ResultId == Guid.Empty ||
            evidence.ApplicationReceiptId == Guid.Empty || evidence.AttemptId == Guid.Empty || evidence.Revision < 1 ||
            !WireJson.IsDigest(evidence.IdempotencyKey) || !WireJson.IsDigest(evidence.RepresentationSha256) ||
            !WireJson.IsUtc(evidence.ObservedAtUtc) || !RelayWire.IsSafeRef(evidence.ExternalCommitRef))
            return false;

        var eventText = evidence.EventId.ToString("D");
        var receiptText = evidence.ApplicationReceiptId.ToString("D");
        var digest = WireJson.Sha256(authenticated);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        using var lookup = Command(db, tx, """
            SELECT event_id,result_id,revision,attempt_id,idempotency_key,representation_digest,
                state,application_receipt_id,application_digest,application_evidence
            FROM relay_inbox_event WHERE event_id=$event OR application_receipt_id=$receipt ORDER BY cursor LIMIT 2
            """, ("$event", eventText), ("$receipt", receiptText));
        using (var row = lookup.ExecuteReader())
        {
            if (!row.Read() || row.GetString(0) != eventText || row.GetString(1) != evidence.ResultId.ToString("D") ||
                row.GetInt32(2) != evidence.Revision || row.IsDBNull(3) || row.GetString(3) != evidence.AttemptId.ToString("D") ||
                row.GetString(4) != evidence.IdempotencyKey || row.GetString(5) != evidence.RepresentationSha256)
                return false;

            if (!row.IsDBNull(7))
            {
                if (row.GetString(7) != receiptText || row.GetString(8) != digest)
                    return false;
                var prior = ReadProtected<RelayApplicationNotice>((byte[])row[9], evidence.EventId, "application-evidence");
                return prior.Evidence == evidence && prior.ExactAuthenticatedEvidence.AsSpan().SequenceEqual(authenticated);
            }
            if ((RelayEventState)row.GetInt32(6) is not (RelayEventState.SendIntentRecorded or RelayEventState.TransportAccepted
                or RelayEventState.Uncertain) || row.Read())
                return false;
        }

        var notice = new RelayApplicationNotice(evidence, digest, authenticated);
        var target = evidence.Outcome == "APPLICATION_CONFIRMED" ? RelayEventState.ApplicationConfirmed : RelayEventState.ApplicationRejected;
        using var write = Command(db, tx, """
            UPDATE relay_inbox_event SET state=$state,reason=NULL,application_receipt_id=$receipt,application_digest=$digest,
                application_evidence=$proof WHERE event_id=$event
            """, ("$state", target), ("$receipt", receiptText), ("$digest", digest), ("$event", eventText),
            ("$proof", Protect(notice, evidence.EventId, "application-evidence")));
        write.ExecuteNonQuery();
        RecordTransition(db, tx, evidence.EventId, evidence.AttemptId, target, null);
        tx.Commit();
        return true;
    }

    public IReadOnlyList<RelayApplicationNotice> ReadPendingApplicationNotices(int limit = 16)
    {
        if (limit is < 1 or > 32)
            throw new ArgumentOutOfRangeException(nameof(limit));
        using var db = Open();
        using var query = Command(db, null, """
            SELECT event_id,application_evidence FROM relay_inbox_event WHERE application_evidence IS NOT NULL
                AND application_notification IS NULL ORDER BY cursor LIMIT $limit
            """, ("$limit", limit));
        using var row = query.ExecuteReader();
        var records = new List<RelayApplicationNotice>();
        while (row.Read())
            records.Add(ReadProtected<RelayApplicationNotice>((byte[])row[1], Guid.Parse(row.GetString(0)), "application-evidence"));
        return records;
    }

    public bool ConfirmCloudApplicationNotice(RelayCloudApplicationAcceptanceV2 acceptance)
    {
        ArgumentNullException.ThrowIfNull(acceptance);
        if (acceptance.SchemaVersion != "2.0" || acceptance.Binding != Binding || acceptance.CloudAcceptanceId == Guid.Empty ||
            acceptance.EventId == Guid.Empty || !WireJson.IsUtc(acceptance.CloudAcceptedAtUtc))
            return false;
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        using var check = Command(db, tx, """
            SELECT application_receipt_id,application_digest,application_notification FROM relay_inbox_event
                WHERE event_id=$event AND application_evidence IS NOT NULL
            """, ("$event", acceptance.EventId.ToString("D")));
        using (var row = check.ExecuteReader())
        {
            if (!row.Read() || row.GetString(0) != acceptance.ApplicationReceiptId.ToString("D") ||
                row.GetString(1) != acceptance.AuthenticatedEvidenceSha256)
                return false;
            if (!row.IsDBNull(2))
                return ReadProtected<RelayCloudApplicationAcceptanceV2>((byte[])row[2], acceptance.EventId, "cloud-application") == acceptance;
        }

        using var write = Command(db, tx, """
            UPDATE relay_inbox_event SET application_notification=$confirmation
            WHERE event_id=$event AND application_notification IS NULL
            """, ("$event", acceptance.EventId.ToString("D")),
            ("$confirmation", Protect(acceptance, acceptance.EventId, "cloud-application")));
        var saved = write.ExecuteNonQuery() == 1;
        tx.Commit();
        return saved;
    }

    private bool CompleteTransport(RelaySendClaim claim, RelayEventState state, string reason)
    {
        ArgumentNullException.ThrowIfNull(claim);
        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        var row = ReadClaim(db, tx, claim);
        if (row is null)
            return false;
        if (row.State == state)
            return true;
        var activeIntent = row.State == RelayEventState.SendIntentRecorded &&
            row.ExpiresAt > clock.GetUtcNow().ToUnixTimeMilliseconds();
        var unconfirmedTransport = row.State == RelayEventState.TransportAccepted && state == RelayEventState.Uncertain;
        if (!activeIntent && !unconfirmedTransport)
            return false;
        var due = state == RelayEventState.TransportAccepted
            ? clock.GetUtcNow().Add(ApplicationWait).ToUnixTimeMilliseconds() : 0;
        Move(db, tx, claim, state, reason, due);
        tx.Commit();
        return true;
    }

    private static ClaimRow? ReadClaim(SqliteConnection db, SqliteTransaction tx, RelaySendClaim claim)
    {
        using var query = Command(db, tx, """
            SELECT state,expires_at_ms,attempt_count,original_event,representation,event_digest FROM relay_inbox_event
            WHERE event_id=$event AND attempt_id=$attempt AND idempotency_key=$key AND result_id=$result AND revision=$revision
                AND expires_at_ms=$expires
            """, ("$event", claim.EventId.ToString("D")), ("$attempt", claim.AttemptId.ToString("D")), ("$key", claim.IdempotencyKey),
            ("$result", claim.ResultId.ToString("D")), ("$revision", claim.Revision),
            ("$expires", claim.ExpiresAtUtc.ToUnixTimeMilliseconds()));
        using var row = query.ExecuteReader();
        return row.Read() ? new ClaimRow((RelayEventState)row.GetInt32(0), row.GetInt64(1), row.GetInt32(2),
            (byte[])row[3], (byte[])row[4], row.GetString(5)) : null;
    }

    private void RefreshAbandoned(SqliteConnection db, SqliteTransaction tx, long now)
    {
        using var find = Command(db, tx, """
            SELECT e.event_id,e.attempt_id,e.idempotency_key,e.result_id,e.revision,e.expires_at_ms,e.state,e.attempt_count
            FROM relay_inbox_event e
            WHERE (e.state IN ($claimed,$intent) AND e.expires_at_ms<=$now)
                OR (e.state=$transport AND COALESCE(NULLIF(e.due_at_ms,0),(
                    SELECT a.occurred_at_ms+$window FROM relay_inbox_attempt_log a
                    WHERE a.event_id=e.event_id AND a.attempt_id=e.attempt_id AND a.transition=$transport
                ))<=$now)
            ORDER BY e.cursor LIMIT 64
            """, ("$claimed", RelayEventState.Claimed), ("$intent", RelayEventState.SendIntentRecorded),
            ("$transport", RelayEventState.TransportAccepted), ("$window", (long)ApplicationWait.TotalMilliseconds), ("$now", now));
        List<(RelaySendClaim Claim, RelayEventState Previous, int Attempts)> abandoned = [];
        using (var row = find.ExecuteReader())
        {
            while (row.Read())
                abandoned.Add((new RelaySendClaim(Guid.Parse(row.GetString(0)), Guid.Parse(row.GetString(1)), row.GetString(2),
                    Guid.Parse(row.GetString(3)), row.GetInt32(4), DateTimeOffset.FromUnixTimeMilliseconds(row.GetInt64(5))),
                    (RelayEventState)row.GetInt32(6), row.GetInt32(7)));
        }
        foreach (var pending in abandoned)
        {
            switch (pending.Previous)
            {
                case RelayEventState.Claimed:
                    Move(db, tx, pending.Claim, RelayEventState.Ready, NoPreparedSend, DelayAfter(pending.Attempts));
                    break;
                case RelayEventState.SendIntentRecorded:
                    Move(db, tx, pending.Claim, RelayEventState.Uncertain, UnknownOutcome);
                    break;
                case RelayEventState.TransportAccepted:
                    Move(db, tx, pending.Claim, RelayEventState.Uncertain, "APPLICATION_RECEIPT_OVERDUE");
                    break;
            }
        }
    }

    private long DelayAfter(int attempts) => clock.GetUtcNow().AddSeconds(Math.Min(60, 1 << Math.Min(attempts, 6))).ToUnixTimeMilliseconds();

    private void Move(SqliteConnection db, SqliteTransaction tx, RelaySendClaim claim, RelayEventState target, string? reason,
        long retryAfter = 0)
    {
        using var update = Command(db, tx, """
            UPDATE relay_inbox_event SET state=$state,reason=$reason,due_at_ms=$due WHERE event_id=$event AND attempt_id=$attempt
            """, ("$state", target), ("$reason", reason), ("$due", retryAfter), ("$event", claim.EventId.ToString("D")),
            ("$attempt", claim.AttemptId.ToString("D")));
        update.ExecuteNonQuery();
        RecordTransition(db, tx, claim.EventId, claim.AttemptId, target, reason);
    }

    private void RecordTransition(SqliteConnection db, SqliteTransaction tx, Guid eventId, Guid attemptId, RelayEventState state, string? reason)
    {
        using var audit = Command(db, tx, """
            INSERT INTO relay_inbox_attempt_log(event_id,attempt_id,transition,reason,occurred_at_ms)
            VALUES ($event,$attempt,$transition,$reason,$now)
            """, ("$event", eventId.ToString("D")), ("$attempt", attemptId.ToString("D")), ("$transition", state), ("$reason", reason),
            ("$now", clock.GetUtcNow().ToUnixTimeMilliseconds()));
        audit.ExecuteNonQuery();
    }

    private sealed record ClaimRow(RelayEventState State, long ExpiresAt, int Attempts, byte[] Event, byte[] Representation,
        string EventDigest);
}
