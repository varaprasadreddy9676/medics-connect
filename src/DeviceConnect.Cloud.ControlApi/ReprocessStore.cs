using Npgsql;

internal sealed partial class ReviewStore
{
    internal static Task<Reply> ReprocessAsync(NpgsqlTransaction tx, Principal p, Guid resultId, ReprocessRequest request,
        string key, CancellationToken ct) =>
        IdempotentAsync(tx, p, "result.reprocess", key, new { resultId, request }, async () =>
        {
            var matching = await Rows(tx, """
                SELECT d.raw_id FROM dc.result_revision r JOIN dc.technical_decision d USING (tenant_id, facility_id, decision_id)
                WHERE r.tenant_id = @tenant AND r.facility_id = @facility AND r.result_id = @result AND r.revision = 1
                """, row => row.GetGuid(0), ct, Scope(p, ("result", resultId)));
            if (matching is not [var raw] || !await LockReviewAsync(tx, p, raw, ct))
                return Reply.Error(404, "NOT_FOUND");

            var draft = (await FindDraftAsync(tx, p, raw, ct))!;
            if (draft.Version != request.ExpectedVersion || draft.JobState is "PENDING" or "LEASED")
                return Reply.Error(409, "REVIEW_VERSION_CONFLICT");
            if (!draft.ApprovedLock || draft.Envelope.ProfileLockSha256 != request.ProfileLockSha256 ||
                draft.AttemptId is not { } previousAttempt || !await LockProfileAsync(tx, p, request.ProfileLockSha256, ct))
                return Reply.Error(422, "REPROCESS_LOCK_MISMATCH");

            var requestId = Guid.NewGuid();
            await Execute(tx, """
                INSERT INTO dc.reprocess_request
                    (tenant_id, facility_id, request_id, raw_id, previous_attempt_id, profile_lock, actor_id, reason)
                VALUES (@tenant, @facility, @request, @raw, @previous, @lock, @actor, @reason);
                UPDATE dc.parse_job SET state = 'PENDING', due_at = clock_timestamp(), failed_attempts = 0
                WHERE tenant_id = @tenant AND facility_id = @facility AND raw_id = @raw
                """, ct, Scope(p, ("request", requestId), ("raw", raw), ("previous", previousAttempt),
                ("lock", request.ProfileLockSha256), ("actor", p.Actor), ("reason", request.Reason)));
            await AuditAsync(tx, p, raw, "REPROCESS_REQUESTED", ct);
            return Reply.Body(202, new { jobId = requestId, status = "PENDING" });
        }, ct);
}
