using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Relay.Core;

public sealed partial class RelayInbox
{
    public string ReadCursor()
    {
        using var db = Open();
        return RelayWire.Cursor(ReadHead(db, null));
    }

    public RelayFeedCommit CommitFeed(RelayRouteBinding authenticatedBinding, string requestedAfter,
        ReadOnlySpan<byte> exactFeedJson, IReadOnlyList<RelayFetchedRevision> revisions)
    {
        if (authenticatedBinding != Binding)
            return Refusal(RelayFeedDisposition.ScopeForbidden);
        if (!RelayWire.Cursor(requestedAfter, out var requested) || exactFeedJson.Length is < 1 or > RelayWire.MaxPageBytes ||
            revisions is not { Count: <= RelayWire.MaxPage })
            return Refusal(RelayFeedDisposition.InvalidPage);

        List<FeedItem> validated;
        try
        {
            var feedBytes = exactFeedJson.ToArray();
            var feed = JsonSerializer.Deserialize<CanonicalCaptureFeedV2>(feedBytes, WireJson.Options);
            if (feed is not { SchemaVersion: "2.0", Items.Length: <= RelayWire.MaxPage } ||
                feed.Items.Length != revisions.Count || (feed.HasMore && feed.Items.Length == 0) ||
                !RelayWire.Cursor(feed.NextCursor, out var next))
                return Refusal(RelayFeedDisposition.InvalidPage);

            using var parsed = JsonDocument.Parse(feedBytes);
            var originals = parsed.RootElement.GetProperty("items");
            validated = new List<FeedItem>(feed.Items.Length);
            var position = requested;
            var seen = new HashSet<Guid>();
            for (var index = 0; index < feed.Items.Length; index++)
            {
                var item = feed.Items[index];
                if (item is null || !item.IsDeliverableFor(Binding.DestinationId))
                    return Refusal(RelayFeedDisposition.InvalidPage);
                if (!RelayWire.Cursor(item.Cursor, out var cursor) || position >= long.MaxValue - 1 || cursor != position + 1)
                    return Refusal(RelayFeedDisposition.CursorGap);
                position = cursor;

                if (revisions[index] is not { ExactBody.Length: > 0 and <= CanonicalCaptureEventV2.MaxRepresentationBytes } revision ||
                    revision.EventId != item.EventId || !seen.Add(item.EventId))
                    return Refusal(RelayFeedDisposition.InvalidPage);

                var exactRevision = revision.ExactBody.ToArray();
                var capture = item.ReadDeliverableRepresentation(exactRevision);
                if (capture is null || (capture.Correction is { } correction &&
                    (correction.RouteId != Binding.RouteId || correction.DestinationId != Binding.DestinationId ||
                     correction.PredecessorEventId == item.EventId)))
                    return Refusal(RelayFeedDisposition.InvalidPage);
                var exactEvent = Encoding.UTF8.GetBytes(originals[index].GetRawText());
                validated.Add(new FeedItem(cursor, item, exactEvent, exactRevision, WireJson.Sha256(exactEvent), capture.Correction));
            }
            if (next != position)
                return Refusal(RelayFeedDisposition.CursorGap);
        }
        catch (JsonException)
        {
            return Refusal(RelayFeedDisposition.InvalidPage);
        }

        try
        {
            using var db = Open();
            using var tx = db.BeginTransaction(deferred: false);
            var head = ReadHead(db, tx);
            if (requested > head)
                return Refusal(RelayFeedDisposition.CursorGap, head);
            var total = 0L;
            var newHead = head;
            var durable = new List<RelayDurableHandoffV2>(validated.Count);
            foreach (var entry in validated)
            {
                var item = entry.Event;
                using var prior = Command(db, tx, """
                    SELECT cursor,event_id,result_id,revision,event_digest,representation_digest,handoff_id,stored_at,
                        original_event,representation
                    FROM relay_inbox_event WHERE cursor=$cursor OR event_id=$event OR (result_id=$result AND revision=$revision)
                    ORDER BY cursor LIMIT 2
                    """, ("$cursor", entry.Cursor), ("$event", item.EventId.ToString("D")), ("$result", item.ResultId.ToString("D")),
                    ("$revision", item.Revision));
                using (var row = prior.ExecuteReader())
                {
                    if (row.Read())
                    {
                        var handoff = ReadHandoff(row);
                        if (handoff.EventId != item.EventId || handoff.ResultId != item.ResultId || handoff.Revision != item.Revision ||
                            handoff.Cursor != item.Cursor || handoff.EventSha256 != entry.EventDigest ||
                            handoff.RepresentationSha256 != item.RepresentationSha256 ||
                            !Unprotect((byte[])row[8], item.EventId, "event").AsSpan().SequenceEqual(entry.EventBytes) ||
                            !Unprotect((byte[])row[9], item.EventId, "revision").AsSpan().SequenceEqual(entry.RevisionBytes) ||
                            row.Read())
                            return Refusal(RelayFeedDisposition.IdentityConflict, head);
                        durable.Add(handoff);
                        continue;
                    }
                }
                if (entry.Cursor <= head || entry.Cursor != newHead + 1)
                    return Refusal(RelayFeedDisposition.CursorGap, head);
                if (entry.Correction is { } correction && !HasExactDurablePredecessor(db, tx, entry, correction))
                    return Refusal(RelayFeedDisposition.IdentityConflict, head);

                var receipt = new RelayDurableHandoffV2("2.0", Binding, Guid.NewGuid(), item.EventId, item.ResultId,
                    item.Revision, item.Cursor, entry.EventDigest, item.RepresentationSha256, WireJson.Utc(clock.GetUtcNow()));
                var eventCipher = Protect(entry.EventBytes.AsSpan(), item.EventId, "event");
                var revisionCipher = Protect(entry.RevisionBytes.AsSpan(), item.EventId, "revision");
                total += eventCipher.Length + revisionCipher.Length + RowOverhead + ApplicationReserveBytes;
                if (total > maximumBytes)
                    return Refusal(RelayFeedDisposition.StorageUnavailable, head);

                using var insert = Command(db, tx, """
                    INSERT INTO relay_inbox_event (cursor,event_id,result_id,revision,event_digest,representation_digest,
                        handoff_id,stored_at,original_event,representation,idempotency_key,correction_assertion_id,
                        correction_assertion_sha256,predecessor_event_id,predecessor_handoff_id,
                        predecessor_application_receipt_id,predecessor_cloud_acceptance_id,
                        predecessor_application_evidence_sha256)
                    VALUES ($cursor,$event,$result,$revision,$eventDigest,$representationDigest,$handoff,$stored,$body,$data,$key,
                        $assertion,$assertionDigest,$predecessor,$predecessorHandoff,$receipt,$acceptance,$evidenceDigest)
                    """, ("$cursor", entry.Cursor), ("$event", item.EventId.ToString("D")), ("$result", item.ResultId.ToString("D")),
                    ("$revision", item.Revision), ("$eventDigest", receipt.EventSha256),
                    ("$representationDigest", receipt.RepresentationSha256), ("$handoff", receipt.HandoffId.ToString("D")),
                    ("$stored", receipt.StoredAtUtc), ("$body", eventCipher), ("$data", revisionCipher), ("$key", TargetKey(item.EventId)),
                    ("$assertion", entry.Correction?.AssertionId.ToString("D")),
                    ("$assertionDigest", entry.Correction?.AssertionSha256),
                    ("$predecessor", entry.Correction?.PredecessorEventId.ToString("D")),
                    ("$predecessorHandoff", entry.Correction?.PredecessorHandoffId.ToString("D")),
                    ("$receipt", entry.Correction?.PredecessorApplicationReceiptId.ToString("D")),
                    ("$acceptance", entry.Correction?.PredecessorCloudAcceptanceId.ToString("D")),
                    ("$evidenceDigest", entry.Correction?.PredecessorApplicationEvidenceSha256));
                insert.ExecuteNonQuery();
                durable.Add(receipt);
                newHead = entry.Cursor;
            }
            if (!ReservePage(db, tx, total, newHead))
                return Refusal(RelayFeedDisposition.StorageUnavailable, head);
            tx.Commit();
            return new RelayFeedCommit(total == 0 ? RelayFeedDisposition.ExactReplay : RelayFeedDisposition.Committed,
                RelayWire.Cursor(newHead), durable.ToArray());
        }
        catch (Exception error) when (IsStorageFailure(error))
        {
            return Refusal(RelayFeedDisposition.StorageUnavailable);
        }
    }

    public IReadOnlyList<RelayDurableHandoffV2> ReadPendingHandoffs(int limit = 32)
    {
        if (limit is < 1 or > 64)
            throw new ArgumentOutOfRangeException(nameof(limit));
        using var db = Open();
        using var query = Command(db, null, """
            SELECT cursor,event_id,result_id,revision,event_digest,representation_digest,handoff_id,stored_at
            FROM relay_inbox_event WHERE cloud_handoff IS NULL ORDER BY cursor LIMIT $limit
            """, ("$limit", limit));
        using var row = query.ExecuteReader();
        var results = new List<RelayDurableHandoffV2>();
        while (row.Read())
            results.Add(ReadHandoff(row));
        return results;
    }

    public bool ConfirmCloudHandoff(RelayRouteBinding authenticatedBinding, RelayCloudHandoffAcceptanceV2 acceptance)
    {
        ArgumentNullException.ThrowIfNull(acceptance);
        if (authenticatedBinding != Binding || acceptance is not { SchemaVersion: "2.0", State: "RELAY_ACCEPTED" } ||
            acceptance.HandoffId == Guid.Empty || acceptance.EventId == Guid.Empty || !WireJson.IsUtc(acceptance.RecordedAtUtc))
            return false;

        using var db = Open();
        using var tx = db.BeginTransaction(deferred: false);
        using var query = Command(db, tx, """
            SELECT cursor,event_id,result_id,revision,event_digest,representation_digest,handoff_id,stored_at,cloud_handoff
            FROM relay_inbox_event WHERE event_id=$event
            """, ("$event", acceptance.EventId.ToString("D")));
        using (var row = query.ExecuteReader())
        {
            if (!row.Read())
                return false;
            var received = ReadHandoff(row);
            if (received.HandoffId != acceptance.HandoffId)
                return false;
            if (!row.IsDBNull(8))
                return ReadProtected<RelayCloudHandoffAcceptanceV2>((byte[])row[8], acceptance.EventId, "cloud-handoff") == acceptance;
        }

        using var save = Command(db, tx, """
            UPDATE relay_inbox_event SET cloud_handoff=$acceptance,state=$ready
            WHERE event_id=$event AND state=$received AND cloud_handoff IS NULL
            """, ("$event", acceptance.EventId.ToString("D")), ("$ready", RelayEventState.Ready),
            ("$received", RelayEventState.InboxDurable), ("$acceptance", Protect(acceptance, acceptance.EventId, "cloud-handoff")));
        var succeeded = save.ExecuteNonQuery() == 1;
        tx.Commit();
        return succeeded;
    }

    private static RelayFeedCommit Refusal(RelayFeedDisposition disposition, long head = 0) =>
        new(disposition, RelayWire.Cursor(head), []);

    private RelayDurableHandoffV2 ReadHandoff(SqliteDataReader row) => new("2.0", Binding, Guid.Parse(row.GetString(6)),
        Guid.Parse(row.GetString(1)), Guid.Parse(row.GetString(2)), row.GetInt32(3), RelayWire.Cursor(row.GetInt64(0)),
        row.GetString(4), row.GetString(5), row.GetString(7));

    private string TargetKey(Guid eventId) => WireJson.Sha256(Encoding.UTF8.GetBytes(
        $"dc-relay-target-v2|{Binding.TenantId:D}|{Binding.FacilityId:D}|{Binding.RouteId:D}|{Binding.DestinationId:D}|{eventId:D}"));

    private byte[] Protect<T>(T value, Guid eventId, string part)
    {
        var buffer = JsonSerializer.SerializeToUtf8Bytes(value, WireJson.Options);
        try
        {
            return Protect(buffer.AsSpan(), eventId, part);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private T ReadProtected<T>(byte[] bytes, Guid eventId, string part) where T : class
    {
        var plain = Unprotect(bytes, eventId, part);
        try
        {
            return JsonSerializer.Deserialize<T>(plain, WireJson.Options) ??
                throw new CryptographicException("The encrypted relay record is invalid.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    private static bool HasExactDurablePredecessor(SqliteConnection db, SqliteTransaction tx, FeedItem entry,
        CanonicalCaptureCorrectionV2 correction)
    {
        using var query = Command(db, tx, """
            SELECT cursor,result_id,revision,representation_digest,handoff_id
            FROM relay_inbox_event WHERE event_id=$event
            """, ("$event", correction.PredecessorEventId.ToString("D")));
        using var row = query.ExecuteReader();
        return row.Read() && row.GetInt64(0) < entry.Cursor && row.GetString(1) == correction.PredecessorResultId.ToString("D") &&
            row.GetInt32(2) == correction.PredecessorRevision && row.GetString(3) == correction.PredecessorRepresentationSha256 &&
            row.GetString(4) == correction.PredecessorHandoffId.ToString("D") && !row.Read();
    }

    private sealed record FeedItem(long Cursor, CanonicalCaptureEventV2 Event, byte[] EventBytes, byte[] RevisionBytes,
        string EventDigest, CanonicalCaptureCorrectionV2? Correction);
}
