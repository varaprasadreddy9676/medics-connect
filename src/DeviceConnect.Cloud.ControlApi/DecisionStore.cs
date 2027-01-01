using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static async Task<Reply> ListAsync(NpgsqlTransaction tx, Principal p, Guid after, int limit, CancellationToken ct)
    {
        var items = await Rows(tx, """
            SELECT j.raw_id, j.state, j.outcome_code, j.attempt_count, d.state, v.state
            FROM dc.parse_job AS j
            LEFT JOIN dc.technical_decision AS d USING (tenant_id, facility_id, raw_id)
            LEFT JOIN dc.parse_candidate AS c ON (c.tenant_id, c.facility_id, c.raw_id, c.attempt_id) =
                (j.tenant_id, j.facility_id, j.raw_id, j.candidate_attempt_id)
            LEFT JOIN dc.context_ref AS ref ON (ref.tenant_id, ref.facility_id, ref.issuer, ref.identifier) =
                (c.tenant_id, c.facility_id, c.context_issuer, c.context_identifier)
            LEFT JOIN dc.context_version AS v ON (v.tenant_id, v.facility_id, v.context_id, v.version) =
                (ref.tenant_id, ref.facility_id, ref.context_id, ref.current_version)
            WHERE j.tenant_id = @tenant AND j.facility_id = @facility AND j.raw_id > @after
            ORDER BY j.raw_id LIMIT @limit
            """, r =>
            {
                var state = ContextState(r.GetString(1), Text(r, 2), Text(r, 4), Text(r, 5));
                return new ReviewSummary(r.GetGuid(0), state.Status, state.Reason, r.GetInt32(3));
            }, ct,
            Scope(p, ("after", after), ("limit", limit + 1)));
        return Reply.Body(200, new
        {
            items = items.Take(limit),
            nextCursor = items.Count > limit ? items[limit - 1].ReviewId.ToString() : null
        });
    }

    internal static async Task<Reply> DetailAsync(NpgsqlTransaction tx, Principal p, Guid id, CancellationToken ct)
    {
        var row = await FindDraftAsync(tx, p, id, ct);
        if (row is null)
            return Reply.Error(404, "NOT_FOUND");

        var context = await ExactContextAsync(tx, p, row, false, ct);
        var state = ContextState(row.JobState, row.Reason, row.Decision, context?.State);
        await AuditAsync(tx, p, id, "REVIEW_EVIDENCE_ACCESSED", ct);
        return Reply.Body(200, new
        {
            reviewId = id, state = state.Status,
            expectedVersion = row.Version, reason = state.Reason, context,
            evidence = new
            {
                rawId = id, row.ReceiptId, row.AttemptId, row.Envelope.PayloadSha256,
                row.Envelope.ProfileLockSha256, row.Envelope.GatewayId, row.Envelope.DeviceId,
                row.Right, row.Left, row.SourceStatus, row.SourceIdentifier, row.Issuer,
                row.Envelope.ReceivedAtUtc, row.CloudReceivedAtUtc
            }
        });
    }

    internal static Task<Reply> ApproveAsync(NpgsqlTransaction tx, Principal p, Guid id, ApproveRequest request,
        string key, CancellationToken ct) =>
        IdempotentAsync(tx, p, "review.approve", key, new { id, request }, async () =>
        {
            if (!await LockReviewAsync(tx, p, id, ct))
                return Reply.Error(404, "NOT_FOUND");
            var row = (await FindDraftAsync(tx, p, id, ct))!;
            if (row.Version != request.ExpectedVersion || row.Decision is not null)
                return Reply.Error(409, "REVIEW_VERSION_CONFLICT");
            if (row is not { JobState: "DONE", Reason: "AWAITING_REVIEW", AttemptId: { }, ApprovedLock: true } ||
                !await LockProfileAsync(tx, p, row.Envelope.ProfileLockSha256, ct))
                return Reply.Error(422, "REVIEW_BLOCKED");

            var context = await ExactContextAsync(tx, p, row, true, ct);
            if (context is not { State: "ACTIVE" } || context.Id.ToString() != request.ContextId ||
                context.Version != request.ContextVersion)
                return Reply.Error(422, "CONTEXT_NOT_VERIFIED");

            var destinations = await Rows(tx, """
                SELECT destination_id FROM dc.destination
                WHERE tenant_id = @tenant AND facility_id = @facility AND enabled
                """, r => r.GetGuid(0), ct, Scope(p));
            if (destinations is not [var destination])
                return Reply.Error(422, "DESTINATION_NOT_APPROVED");

            var approvedAt = await ServerTimeAsync(tx, ct);
            var decisionId = Guid.NewGuid();
            var resultId = Guid.NewGuid();
            var eventId = Guid.NewGuid();
            var eventType = "deviceconnect.result.eligible.v1";
            var representation = new
            {
                schemaVersion = "1.0", resultId, revision = 1, technicalStatus = "ELIGIBLE",
                row.SourceStatus,
                context = new { contextId = context.Id, contextVersion = context.Version, system = row.Issuer,
                    value = row.SourceIdentifier, match = "EXACT_VERIFIED" },
                observations = new[] { Observation("R", "right", row.Right), Observation("L", "left", row.Left) },
                provenance = new
                {
                    rawId = id, row.ReceiptId, row.Envelope.ProfileLockSha256, row.ParserPackageSha256,
                    row.MappingVersion, sourceObservedAt = (string?)null, timeQuality = "device-time-not-provided",
                    gatewayReceivedAtUtc = row.Envelope.ReceivedAtUtc, row.CloudReceivedAtUtc,
                    row.Envelope.GatewayId, row.Envelope.DeviceId, parseAttemptId = row.AttemptId,
                    technicalApprovalId = decisionId, technicalApprovedAtUtc = approvedAt,
                    rawPayloadSha256 = row.Envelope.PayloadSha256
                }
            };
            var notification = new
            {
                specversion = "1.0", id = eventId, source = "urn:deviceconnect:demo", type = eventType,
                subject = $"results/{resultId}", time = approvedAt, datacontenttype = "application/json",
                data = new { resultId, revision = 1, resourcePath = $"/api/v1/results/{resultId}/revisions/1" }
            };

            await Execute(tx, """
                INSERT INTO dc.technical_decision (tenant_id, facility_id, raw_id, decision_id, attempt_id,
                    context_id, context_version, actor_id, state, reason, decided_at)
                VALUES (@tenant, @facility, @raw, @decision, @attempt, @context, @context_version,
                        @actor, 'ELIGIBLE', @reason, CAST(@at AS timestamptz));
                INSERT INTO dc.result_revision (tenant_id, facility_id, result_id, revision, decision_id, representation)
                VALUES (@tenant, @facility, @result, 1, @decision, CAST(@representation AS jsonb));
                INSERT INTO dc.outbox (tenant_id, facility_id, event_id, result_id, revision, event_type, body)
                VALUES (@tenant, @facility, @event, @result, 1, @event_type, @body);
                INSERT INTO dc.delivery (tenant_id, facility_id, destination_id, event_id)
                VALUES (@tenant, @facility, @destination, @event)
                """, ct, Scope(p, ("raw", id), ("decision", decisionId), ("attempt", row.AttemptId.Value),
                ("context", context.Id), ("context_version", context.Version), ("actor", p.Actor),
                ("reason", request.Reason), ("at", approvedAt), ("result", resultId), ("event", eventId),
                ("event_type", eventType), ("destination", destination),
                ("representation", JsonSerializer.Serialize(representation, WireJson.Options)),
                ("body", JsonSerializer.SerializeToUtf8Bytes(notification, WireJson.Options))));
            await AuditAsync(tx, p, id, "TECHNICALLY_APPROVED", ct);
            return Reply.Body(201, new { reviewId = id, technicalApprovalId = decisionId, resultId, revision = 1,
                technicalStatus = "ELIGIBLE", eventId, approvedAtUtc = approvedAt });
        }, ct);

    internal static Task<Reply> RejectAsync(NpgsqlTransaction tx, Principal p, Guid id, RejectRequest request,
        string key, CancellationToken ct) =>
        IdempotentAsync(tx, p, "review.reject", key, new { id, request }, async () =>
        {
            if (!await LockReviewAsync(tx, p, id, ct))
                return Reply.Error(404, "NOT_FOUND");
            var row = (await FindDraftAsync(tx, p, id, ct))!;
            if (row.Version != request.ExpectedVersion || row.Decision is not null)
                return Reply.Error(409, "REVIEW_VERSION_CONFLICT");
            if (row.JobState is "PENDING" or "LEASED")
                return Reply.Error(422, "REVIEW_BLOCKED");
            var decisionId = Guid.NewGuid();
            await Execute(tx, """
                INSERT INTO dc.technical_decision
                    (tenant_id, facility_id, raw_id, decision_id, actor_id, state, reason)
                VALUES (@tenant, @facility, @raw, @decision, @actor, 'REJECTED', @reason)
                """, ct, Scope(p, ("raw", id), ("decision", decisionId), ("actor", p.Actor), ("reason", request.Reason)));
            await AuditAsync(tx, p, id, "TECHNICALLY_REJECTED", ct);
            return Reply.Body(201, new { reviewId = id, technicalRejectionId = decisionId, technicalStatus = "REJECTED" });
        }, ct);

    private static async Task<bool> LockReviewAsync(NpgsqlTransaction tx, Principal p, Guid id, CancellationToken ct) =>
        (await Rows(tx, """
            SELECT raw_id FROM dc.parse_job WHERE tenant_id = @tenant AND facility_id = @facility AND raw_id = @raw
            FOR UPDATE
            """, r => r.GetGuid(0), ct, Scope(p, ("raw", id)))).Count == 1;

    private static async Task<bool> LockProfileAsync(NpgsqlTransaction tx, Principal p, string digest, CancellationToken ct) =>
        (await Rows(tx, "SELECT dc.lock_approved_profile(@tenant, @facility, @digest)",
            row => row.GetBoolean(0), ct, Scope(p, ("digest", digest)))).Single();

    private static async Task<Draft?> FindDraftAsync(NpgsqlTransaction tx, Principal p, Guid id, CancellationToken ct) =>
        (await Rows(tx, """
            SELECT j.state, j.outcome_code, j.attempt_count, j.candidate_attempt_id, raw.envelope,
                r.receipt_id, r.received_at, c.context_issuer, c.context_identifier, c.source_status,
                c.right_value, c.left_value, a.parser_package_sha256, l.mapping_version,
                (l.revoked_at IS NULL AND l.profile_lock IS NOT NULL), d.state
            FROM dc.parse_job j
            JOIN dc.raw_record raw USING (tenant_id, facility_id, raw_id)
            JOIN dc.receipt r USING (tenant_id, facility_id, raw_id)
            LEFT JOIN dc.parse_candidate c ON (c.tenant_id, c.facility_id, c.raw_id, c.attempt_id) =
                (j.tenant_id, j.facility_id, j.raw_id, j.candidate_attempt_id)
            LEFT JOIN dc.parse_attempt a ON (a.tenant_id, a.facility_id, a.raw_id, a.attempt_id) =
                (c.tenant_id, c.facility_id, c.raw_id, c.attempt_id)
            LEFT JOIN dc.profile_lock l ON (l.tenant_id, l.facility_id, l.profile_lock) =
                (raw.tenant_id, raw.facility_id, raw.profile_lock)
            LEFT JOIN dc.technical_decision d ON (d.tenant_id, d.facility_id, d.raw_id) =
                (j.tenant_id, j.facility_id, j.raw_id)
            WHERE j.tenant_id = @tenant AND j.facility_id = @facility AND j.raw_id = @raw
            """, r => new Draft(r.GetString(0), Text(r, 1), r.GetInt32(2), r.IsDBNull(3) ? null : r.GetGuid(3),
                JsonSerializer.Deserialize<RawEnvelope>(r.GetString(4), WireJson.Options)!, r.GetGuid(5),
                WireJson.Utc(r.GetDateTime(6)), Text(r, 7), Text(r, 8), Text(r, 9), Text(r, 10), Text(r, 11),
                Text(r, 12), Text(r, 13), r.GetBoolean(14), Text(r, 15)), ct, Scope(p, ("raw", id)))).SingleOrDefault();

    private static Task<ContextVersion?> ExactContextAsync(NpgsqlTransaction tx, Principal p, Draft row, bool forApproval,
        CancellationToken ct) => row is { Issuer: { } issuer, SourceIdentifier: { Length: > 0 } identifier }
        ? FindContextAsync(tx, p, issuer, identifier, forApproval, ct)
        : Task.FromResult<ContextVersion?>(null);

    private static object Observation(string sourceField, string side, string? exactValue) => new
    {
        code = $"iop.{side}", laterality = side, sourceField, valueOriginal = exactValue,
        valueDecimal = exactValue, unitOriginal = (string?)null, unitProfileDeclared = "mmHg"
    };

    private static (string Status, string? Reason) ContextState(string jobState, string? jobReason, string? decision,
        string? contextState)
    {
        if (decision is not null)
            return (decision, jobReason);
        if (jobState == "DONE" && jobReason == "AWAITING_REVIEW" && contextState != "ACTIVE")
            return ("HELD", contextState == "CANCELLED" ? "CONTEXT_CANCELLED" : "CONTEXT_UNMATCHED");
        return (jobState, jobReason);
    }

    private static string? Text(System.Data.Common.DbDataReader row, int index) =>
        row.IsDBNull(index) ? null : row.GetString(index);

    private sealed record ReviewSummary(Guid ReviewId, string State, string? Reason, int ExpectedVersion);
    private sealed record Draft(string JobState, string? Reason, int Version, Guid? AttemptId, RawEnvelope Envelope,
        Guid ReceiptId, string CloudReceivedAtUtc, string? Issuer, string? SourceIdentifier, string? SourceStatus,
        string? Right, string? Left, string? ParserPackageSha256, string? MappingVersion, bool ApprovedLock, string? Decision);
}
