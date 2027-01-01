using Npgsql;
using NpgsqlTypes;

namespace DeviceConnect.Cloud.Worker;

public sealed class ParseStore(NpgsqlDataSource dataSource, Guid actorId)
{
    private const int MaxFailures = 5;
    private const int LeaseSeconds = 30;

    public async Task<ParseLease?> ClaimAsync(WorkerScope scope, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await ApplyScope(transaction, scope, cancellationToken);

        var claim = await ReadClaim(transaction, scope, cancellationToken);
        if (claim is null)
        {
            await transaction.CommitAsync(cancellationToken);
            return null;
        }

        var lease = claim.Lease;
        if (claim.Expired)
        {
            lease = lease with { FailedAttempts = lease.FailedAttempts + 1 };
            bool exhausted = lease.FailedAttempts >= MaxFailures;
            await RecordAttempt(transaction, lease, "EXPIRED",
                exhausted ? "PARSE_RETRY_EXHAUSTED" : "PARSE_LEASE_EXPIRED", cancellationToken);
            if (exhausted)
            {
                if (!await FinalizeJob(transaction, lease, "HELD", "PARSE_RETRY_EXHAUSTED", null,
                    requireFreshLease: false, cancellationToken))
                    throw new InvalidOperationException("EXPIRED_LEASE_CHANGED");
                await transaction.CommitAsync(cancellationToken);
                return null;
            }
        }

        lease = lease with { AttemptId = Guid.NewGuid(), AttemptNumber = checked(lease.AttemptNumber + 1) };
        await using var command = JobCommand(transaction, lease, """
            UPDATE dc.parse_job SET state = 'LEASED', attempt_count = @attempt_number, failed_attempts = @failures,
                lease_token = @attempt, lease_started_at = clock_timestamp(),
                lease_expires_at = clock_timestamp() + @seconds * interval '1 second', outcome_code = NULL
            WHERE tenant_id = @tenant AND facility_id = @facility AND raw_id = @raw
            RETURNING lease_started_at
            """);
        command.Parameters.AddWithValue("seconds", LeaseSeconds);
        var started = (DateTime)(await command.ExecuteScalarAsync(cancellationToken)
            ?? throw new InvalidOperationException("CLAIM_UPDATE_MISSING"));
        await transaction.CommitAsync(cancellationToken);
        return lease with { StartedAt = started };
    }

    public async Task<bool> CompleteAsync(ParseLease lease, ParseOutcome requested,
        CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await ApplyScope(transaction, lease.Scope, cancellationToken);

        Guid? currentCandidate;
        await using (var fence = JobCommand(transaction, lease, """
            SELECT candidate_attempt_id FROM dc.parse_job
            WHERE tenant_id = @tenant AND facility_id = @facility AND raw_id = @raw
              AND state = 'LEASED' AND lease_token = @attempt AND attempt_count = @attempt_number
              AND lease_expires_at > clock_timestamp()
            FOR UPDATE
            """))
        await using (var reader = await fence.ExecuteReaderAsync(cancellationToken))
        {
            if (!await reader.ReadAsync(cancellationToken))
                return false;

            currentCandidate = reader.IsDBNull(0) ? null : reader.GetGuid(0);
        }

        var outcome = requested;
        if (lease.Parser is { Revoked: false } &&
            !await IsStillApproved(transaction, lease, cancellationToken))
            outcome = ParseOutcome.Hold("BLOCKED_VERSION", outcome.Source);

        if (outcome.Source is { } source)
        {
            var collision = await CheckSource(transaction, lease, source, cancellationToken);
            if (collision is { } finding)
            {
                if (finding.ChangedBytes)
                    await HoldConflictedSource(transaction, lease, source, finding.OriginalRawId, cancellationToken);
                outcome = ParseOutcome.Hold(finding.ChangedBytes ? "SOURCE_MESSAGE_COLLISION" : "POTENTIAL_SOURCE_REPLAY");
            }
        }

        if (currentCandidate is { } previous && outcome.Candidate is { } candidate &&
            !await ExactOutputMatches(transaction, lease, previous, candidate, cancellationToken))
            outcome = ParseOutcome.Hold("REPRESENTATION_DRIFT", candidate: candidate);

        if (outcome.Status == "RETRY")
        {
            lease = lease with { FailedAttempts = lease.FailedAttempts + 1 };
            if (lease.FailedAttempts >= MaxFailures)
                outcome = ParseOutcome.Hold("PARSE_RETRY_EXHAUSTED");
        }

        await RecordAttempt(transaction, lease, outcome.Status, outcome.Code, cancellationToken);
        if (outcome.Candidate is { } preserved)
            await RecordCandidate(transaction, lease, preserved, cancellationToken);
        var state = outcome.Status switch
        {
            "PARSED" => "DONE",
            "RETRY" => "PENDING",
            _ => "HELD"
        };
        var candidateAttempt = outcome.Code != "REPRESENTATION_DRIFT" && outcome.Candidate is not null
            ? lease.AttemptId
            : currentCandidate;
        if (!await FinalizeJob(transaction, lease, state, outcome.Code, candidateAttempt,
            requireFreshLease: true, cancellationToken))
            return false;

        await transaction.CommitAsync(cancellationToken);
        return true;
    }

    private static async Task<Claim?> ReadClaim(NpgsqlTransaction transaction, WorkerScope scope,
        CancellationToken cancellationToken)
    {
        await using var command = ScopedCommand(transaction, scope, """
            SELECT r.raw_id, r.assignment_id, r.generation, r.profile_lock, r.envelope::text, r.payload,
                j.lease_token, j.attempt_count, j.failed_attempts, j.lease_started_at,
                p.plugin_id, p.package_version, p.manifest_sha256, p.parser_package_sha256,
                p.mapping_version, p.context_issuer, p.revoked_at IS NOT NULL
            FROM dc.parse_job AS j
            JOIN dc.raw_record AS r USING (tenant_id, facility_id, raw_id)
            LEFT JOIN dc.profile_lock AS p
              ON p.tenant_id = r.tenant_id AND p.facility_id = r.facility_id AND p.profile_lock = r.profile_lock
            WHERE j.tenant_id = @tenant AND j.facility_id = @facility
              AND ((j.state = 'PENDING' AND j.due_at <= clock_timestamp()) OR
                   (j.state = 'LEASED' AND j.lease_expires_at <= clock_timestamp()))
              AND NOT EXISTS (
                  SELECT 1 FROM dc.raw_record AS prior
                  JOIN dc.parse_job AS prior_job USING (tenant_id, facility_id, raw_id)
                  WHERE prior.tenant_id = r.tenant_id AND prior.facility_id = r.facility_id
                    AND prior.assignment_id = r.assignment_id AND prior.generation = r.generation
                    AND prior.sequence < r.sequence AND prior_job.state IN ('PENDING', 'LEASED')
              )
            ORDER BY j.due_at, r.raw_id
            FOR UPDATE OF j SKIP LOCKED LIMIT 1
            """);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
            return null;

        var parser = reader.IsDBNull(10) ? null : new ApprovedParser(reader.GetString(10), reader.GetString(11),
            reader.GetString(12), reader.GetString(13), reader.GetString(14), reader.GetString(15), reader.GetBoolean(16));
        bool expired = !reader.IsDBNull(6);
        var lease = new ParseLease(scope, reader.GetGuid(0), reader.GetGuid(1), reader.GetInt64(2),
            expired ? reader.GetGuid(6) : Guid.Empty,
            reader.GetInt32(7), reader.GetInt32(8), expired ? reader.GetFieldValue<DateTime>(9) : default,
            reader.GetString(3), reader.GetString(4), reader.GetFieldValue<byte[]>(5), parser);
        return new Claim(lease, expired);
    }

    private static async Task<bool> IsStillApproved(NpgsqlTransaction transaction, ParseLease lease,
        CancellationToken cancellationToken)
    {
        await using var command = JobCommand(transaction, lease, """
            SELECT EXISTS (
                SELECT 1 FROM dc.profile_lock
                WHERE tenant_id = @tenant AND facility_id = @facility AND profile_lock = @profile
                  AND manifest_sha256 = @manifest AND parser_package_sha256 = @package AND revoked_at IS NULL
            )
            """);
        return await command.ExecuteScalarAsync(cancellationToken) is true;
    }

    private async Task HoldConflictedSource(NpgsqlTransaction transaction, ParseLease lease, SourceEvidence source, Guid originalRawId,
        CancellationToken cancellationToken)
    {
        await using var command = JobCommand(transaction, lease, """
            UPDATE dc.source_message SET conflicted_at = clock_timestamp()
            WHERE tenant_id = @tenant AND facility_id = @facility AND first_raw_id = @original
              AND assignment_id = @assignment AND generation = @generation AND source_message_id = @mid
              AND conflicted_at IS NULL;
            UPDATE dc.parse_job SET state = 'HELD', outcome_code = 'SOURCE_MESSAGE_COLLISION'
            WHERE tenant_id = @tenant AND facility_id = @facility AND raw_id = @original
              AND state = 'DONE' AND outcome_code = 'AWAITING_REVIEW';
            INSERT INTO dc.audit (tenant_id, facility_id, actor_id, resource_id, code)
            VALUES (@tenant, @facility, @actor, @original, 'SOURCE_MESSAGE_COLLISION')
            """);
        command.Parameters.AddWithValue("original", originalRawId);
        command.Parameters.AddWithValue("assignment", lease.AssignmentId);
        command.Parameters.AddWithValue("generation", lease.Generation);
        command.Parameters.AddWithValue("mid", source.MessageId);
        command.Parameters.AddWithValue("actor", actorId);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<SourceCollision?> CheckSource(NpgsqlTransaction transaction, ParseLease lease,
        SourceEvidence source, CancellationToken cancellationToken)
    {
        await using (var insert = SourceCommand("""
            INSERT INTO dc.source_message (tenant_id, facility_id, assignment_id, generation,
                source_message_id, first_raw_id, payload_sha256)
            VALUES (@tenant, @facility, @assignment, @generation, @mid, @raw, @sha)
            ON CONFLICT DO NOTHING
            """))
        {
            insert.Parameters.AddWithValue("sha", source.PayloadSha256);
            if (await insert.ExecuteNonQueryAsync(cancellationToken) == 1)
                return null;
        }

        await using var command = SourceCommand("""
            SELECT m.first_raw_id, m.payload_sha256, r.payload, m.conflicted_at IS NOT NULL
            FROM dc.source_message AS m
            JOIN dc.raw_record AS r ON r.tenant_id = m.tenant_id AND r.facility_id = m.facility_id
                AND r.raw_id = m.first_raw_id
            WHERE m.tenant_id = @tenant AND m.facility_id = @facility
              AND m.assignment_id = @assignment AND m.generation = @generation AND m.source_message_id = @mid
            """);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
            throw new InvalidOperationException("SOURCE_EVIDENCE_MISSING");

        if (reader.GetBoolean(3))
            return new SourceCollision(reader.GetGuid(0), true);
        if (reader.GetGuid(0) == lease.RawId)
            return null;

        bool exact = reader.GetString(1) == source.PayloadSha256 &&
            reader.GetFieldValue<byte[]>(2).AsSpan().SequenceEqual(lease.Payload);
        return new SourceCollision(reader.GetGuid(0), !exact);

        NpgsqlCommand SourceCommand(string sql)
        {
            var query = JobCommand(transaction, lease, sql);
            query.Parameters.AddWithValue("assignment", lease.AssignmentId);
            query.Parameters.AddWithValue("generation", lease.Generation);
            query.Parameters.AddWithValue("mid", source.MessageId);
            return query;
        }
    }

    private static async Task<bool> ExactOutputMatches(NpgsqlTransaction transaction, ParseLease lease,
        Guid previous, Candidate candidate, CancellationToken cancellationToken)
    {
        await using var command = JobCommand(transaction, lease, """
            SELECT output_sha256 FROM dc.parse_candidate
            WHERE tenant_id = @tenant AND facility_id = @facility AND raw_id = @raw AND attempt_id = @previous
            """);
        command.Parameters.AddWithValue("previous", previous);
        return await command.ExecuteScalarAsync(cancellationToken) is string hash && hash == candidate.OutputSha256;
    }

    private async Task RecordAttempt(NpgsqlTransaction transaction, ParseLease lease, string status, string reason,
        CancellationToken cancellationToken)
    {
        await using var command = JobCommand(transaction, lease, """
            INSERT INTO dc.parse_attempt (tenant_id, facility_id, raw_id, attempt_id, attempt_number,
                profile_lock, manifest_sha256, parser_package_sha256, status, reason, started_at)
            VALUES (@tenant, @facility, @raw, @attempt, @attempt_number, @profile, @manifest, @package,
                @status, @reason, @started);
            INSERT INTO dc.audit (tenant_id, facility_id, actor_id, resource_id, code)
            VALUES (@tenant, @facility, @actor, @raw, @reason)
            """);
        command.Parameters.AddWithValue("status", status);
        command.Parameters.AddWithValue("reason", reason);
        command.Parameters.AddWithValue("started", lease.StartedAt);
        command.Parameters.AddWithValue("actor", actorId);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task RecordCandidate(NpgsqlTransaction transaction, ParseLease lease, Candidate candidate,
        CancellationToken cancellationToken)
    {
        await using var command = JobCommand(transaction, lease, """
            INSERT INTO dc.parse_candidate (tenant_id, facility_id, raw_id, attempt_id, context_issuer,
                context_identifier, source_message_id, source_status, right_value, left_value, output_sha256)
            VALUES (@tenant, @facility, @raw, @attempt, @issuer, @context_id, @mid, @source_status,
                @right_value, @left_value, @sha)
            """);
        command.Parameters.AddWithValue("issuer", candidate.ContextIssuer);
        command.Parameters.AddWithValue("context_id", candidate.ContextIdentifier);
        command.Parameters.AddWithValue("mid", candidate.SourceMessageId);
        command.Parameters.AddWithValue("source_status", candidate.SourceStatus);
        command.Parameters.AddWithValue("right_value", candidate.RightValue);
        command.Parameters.AddWithValue("left_value", candidate.LeftValue);
        command.Parameters.AddWithValue("sha", candidate.OutputSha256);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<bool> FinalizeJob(NpgsqlTransaction transaction, ParseLease lease, string state, string code,
        Guid? candidateAttemptId, bool requireFreshLease, CancellationToken cancellationToken)
    {
        await using var command = JobCommand(transaction, lease, """
            UPDATE dc.parse_job SET state = @state, due_at = clock_timestamp() + @delay * interval '1 second',
                outcome_code = @code, failed_attempts = @failures, lease_token = NULL, lease_started_at = NULL,
                lease_expires_at = NULL, candidate_attempt_id = coalesce(@candidate, candidate_attempt_id)
            WHERE tenant_id = @tenant AND facility_id = @facility AND raw_id = @raw AND lease_token = @attempt
              AND (NOT @fresh_lease OR lease_expires_at > clock_timestamp())
            """);
        int delay = state == "PENDING" ? 1 << Math.Clamp(lease.FailedAttempts - 1, 0, 4) : 0;
        command.Parameters.AddWithValue("state", state);
        command.Parameters.AddWithValue("code", code);
        command.Parameters.AddWithValue("delay", delay);
        command.Parameters.AddWithValue("candidate", NpgsqlDbType.Uuid, (object?)candidateAttemptId ?? DBNull.Value);
        command.Parameters.AddWithValue("fresh_lease", requireFreshLease);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    private static async Task ApplyScope(NpgsqlTransaction transaction, WorkerScope scope,
        CancellationToken cancellationToken)
    {
        await using var command = ScopedCommand(transaction, scope, """
            SELECT set_config('dc.tenant_id', cast(@tenant AS text), true),
                   set_config('dc.facility_id', cast(@facility AS text), true),
                   dc.worker_has_scope(@tenant, @facility)
            """);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken) || !reader.GetBoolean(2))
            throw new InvalidOperationException("WORKER_SCOPE_NOT_GRANTED");
    }

    private static NpgsqlCommand ScopedCommand(NpgsqlTransaction transaction, WorkerScope scope, string sql)
    {
        var command = new NpgsqlCommand(sql, transaction.Connection, transaction);
        command.Parameters.AddWithValue("tenant", scope.TenantId);
        command.Parameters.AddWithValue("facility", scope.FacilityId);
        return command;
    }

    private static NpgsqlCommand JobCommand(NpgsqlTransaction transaction, ParseLease lease, string sql)
    {
        var command = ScopedCommand(transaction, lease.Scope, sql);
        command.Parameters.AddWithValue("raw", lease.RawId);
        command.Parameters.AddWithValue("attempt", lease.AttemptId);
        command.Parameters.AddWithValue("attempt_number", lease.AttemptNumber);
        command.Parameters.AddWithValue("failures", lease.FailedAttempts);
        command.Parameters.AddWithValue("profile", lease.ProfileLock);
        command.Parameters.AddWithValue("manifest", NpgsqlDbType.Text, (object?)lease.Parser?.ManifestSha256 ?? DBNull.Value);
        command.Parameters.AddWithValue("package", NpgsqlDbType.Text, (object?)lease.Parser?.ParserPackageSha256 ?? DBNull.Value);
        return command;
    }

    private sealed record Claim(ParseLease Lease, bool Expired);
    private sealed record SourceCollision(Guid OriginalRawId, bool ChangedBytes);
}
