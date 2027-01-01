using Npgsql;
using NpgsqlTypes;

namespace DeviceConnect.Cloud.CaptureWorker;

public sealed class CaptureParseStore(NpgsqlDataSource source, Guid actorId)
{
    private const int MaxFailures = 5;
    private const int LeaseSeconds = 30;

    public async Task<CaptureParsingLease?> ClaimAsync(CaptureWorkerScope scope, CancellationToken ct)
    {
        await using var connection = await source.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        await ScopeAsync(tx, scope, ct);

        var claim = await ReadClaimAsync(tx, scope, ct);
        if (claim is null)
        {
            await tx.CommitAsync(ct);
            return null;
        }

        var lease = claim.Next;
        if (lease.AttemptId != Guid.Empty)
        {
            lease = lease with { FailedAttempts = lease.FailedAttempts + 1 };
            var old = lease with { Package = claim.PreviousBinding };
            var exhausted = lease.FailedAttempts >= MaxFailures;
            await RecordAttemptAsync(tx, old, "EXPIRED",
                exhausted ? "CAPTURE_PARSE_RETRY_EXHAUSTED" : "CAPTURE_PARSE_LEASE_EXPIRED", ct);
            if (exhausted)
            {
                if (!await FinalizeAsync(tx, old, "HELD", "CAPTURE_PARSE_RETRY_EXHAUSTED", null, false, ct))
                    throw new InvalidOperationException("CAPTURE_EXPIRED_LEASE_CHANGED");
                await tx.CommitAsync(ct);
                return null;
            }
        }

        var authority = await CurrentSourceHoldAsync(tx, lease, ct);
        lease = lease with { AttemptId = Guid.NewGuid(), AttemptNumber = checked(lease.AttemptNumber + 1),
            AuthorityHold = authority };
        await using var command = Work(tx, """
            UPDATE dc.capture_parse_job SET state = 'LEASED', lease_token = @attempt,
                lease_started_at = clock_timestamp(), lease_expires_at = clock_timestamp() + @lease_seconds * interval '1 second',
                lease_manifest_sha256 = @manifest, lease_package_sha256 = @package,
                lease_mapping_version = @mapping, lease_package_version = @version,
                attempt_count = @number, failed_attempts = @failed, outcome_code = NULL
            WHERE tenant_id = @tenant AND facility_id = @facility AND raw_id = @raw
            RETURNING lease_started_at
            """, lease);
        command.Parameters.AddWithValue("lease_seconds", LeaseSeconds);
        var began = (DateTime)(await command.ExecuteScalarAsync(ct)
            ?? throw new InvalidOperationException("CAPTURE_CLAIM_UPDATE_MISSING"));
        await tx.CommitAsync(ct);
        return lease with { StartedAt = began };
    }

    public async Task<bool> CompleteAsync(CaptureParsingLease lease, CaptureParseDecision result, CancellationToken ct)
    {
        await using var connection = await source.OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        await ScopeAsync(tx, lease.Scope, ct);

        Guid? priorCandidate;
        await using (var fence = Work(tx, """
            SELECT candidate_attempt_id FROM dc.capture_parse_job
            WHERE tenant_id = @tenant AND facility_id = @facility AND raw_id = @raw
                AND state = 'LEASED' AND lease_token = @attempt AND attempt_count = @number
                AND lease_expires_at > clock_timestamp()
            FOR UPDATE
            """, lease))
        await using (var row = await fence.ExecuteReaderAsync(ct))
        {
            if (!await row.ReadAsync(ct))
                return false;
            priorCandidate = row.IsDBNull(0) ? null : row.GetGuid(0);
        }

        var authorityHold = await CurrentSourceHoldAsync(tx, lease, ct) ?? lease.AuthorityHold;
        if (lease.Package is not null && !await ExactPackageApprovedAsync(tx, lease, ct))
            result = CaptureParseDecision.Hold(authorityHold ?? "CAPTURE_EXACT_PACKAGE_REFUSED");
        else if (authorityHold is not null)
            result = CaptureParseDecision.Hold(authorityHold, result.Candidate);

        if (priorCandidate is Guid prior && result.Candidate is { } draft &&
            !await OutputMatchesAsync(tx, lease, prior, draft.OutputSha256, ct))
            result = CaptureParseDecision.Hold(authorityHold ?? "CAPTURE_REPRESENTATION_DRIFT", draft);

        if (result.Status == "RETRY")
        {
            lease = lease with { FailedAttempts = lease.FailedAttempts + 1 };
            if (lease.FailedAttempts >= MaxFailures)
                result = CaptureParseDecision.Hold("CAPTURE_PARSE_RETRY_EXHAUSTED");
        }

        await RecordAttemptAsync(tx, lease, result.Status, result.Code, ct);
        if (result.Candidate is { } candidate)
            await InsertCandidateAsync(tx, lease, candidate, ct);

        var state = result.Status switch { "PARSED" => "DONE", "RETRY" => "PENDING", _ => "HELD" };
        var pointer = priorCandidate ?? (result.Candidate is null ? (Guid?)null : lease.AttemptId);
        if (!await FinalizeAsync(tx, lease, state, result.Code, pointer, true, ct))
            return false;

        await tx.CommitAsync(ct);
        return true;
    }

    private static async Task<Claim?> ReadClaimAsync(NpgsqlTransaction tx, CaptureWorkerScope scope, CancellationToken ct)
    {
        await using var query = Scoped(tx, """
            SELECT r.raw_id, i.assignment_id, i.generation, i.sequence, i.gateway_id, i.device_id, i.profile_lock,
                r.command_id, r.session_id, r.context_id, r.context_version, c.issuer, r.source_message_id,
                r.receipt_id, r.received_at, e.captured_at_utc, r.envelope::text, r.payload,
                j.lease_token, j.attempt_count, j.failed_attempts, j.lease_started_at,
                p.package_version, p.parser_manifest_sha256, p.parser_package_sha256, p.mapping_version, p.context_issuer,
                j.lease_package_version, j.lease_manifest_sha256, j.lease_package_sha256, j.lease_mapping_version
            FROM dc.capture_parse_job j
            JOIN dc.captured_raw r USING (tenant_id,facility_id,raw_id)
            JOIN dc.raw_evidence_identity i USING (tenant_id,facility_id,raw_id)
            JOIN dc.context_issuance c USING (tenant_id,facility_id,context_id)
            LEFT JOIN dc.capture_evidence e ON (e.tenant_id,e.facility_id,e.command_id,e.raw_id) =
                (r.tenant_id,r.facility_id,r.command_id,r.raw_id)
            LEFT JOIN dc.capture_command command ON (command.tenant_id,command.facility_id,command.command_id) =
                (r.tenant_id,r.facility_id,r.command_id)
            LEFT JOIN dc.profile_lock base ON (base.tenant_id,base.facility_id,base.profile_lock) =
                (i.tenant_id,i.facility_id,i.profile_lock) AND base.revoked_at IS NULL
            LEFT JOIN dc.capture_parse_profile p ON
                (p.tenant_id,p.facility_id,p.profile_lock,p.plugin_id,p.package_version,p.parser_manifest_sha256,
                    p.parser_package_sha256,p.mapping_version,p.context_issuer) =
                (base.tenant_id,base.facility_id,base.profile_lock,base.plugin_id,base.package_version,base.manifest_sha256,
                    base.parser_package_sha256,base.mapping_version,base.context_issuer) AND p.revoked_at IS NULL
            WHERE j.tenant_id = @tenant AND j.facility_id = @facility AND i.protocol = 'CAPTURE_V2'
                AND ((j.state='PENDING' AND j.due_at <= clock_timestamp() AND
                    (r.command_id IS NULL OR command.state IN ('COMPLETED','UNCERTAIN','FAILED','CANCELLED','EXPIRED')
                        OR command.deadline_at <= clock_timestamp()))
                    OR (j.state='LEASED' AND j.lease_expires_at <= clock_timestamp()))
                AND NOT EXISTS (
                    SELECT 1 FROM dc.capture_parse_job previous
                    JOIN dc.raw_evidence_identity pi USING (tenant_id,facility_id,raw_id)
                    WHERE previous.tenant_id = j.tenant_id AND previous.facility_id = j.facility_id
                      AND pi.assignment_id = i.assignment_id AND pi.generation = i.generation AND pi.sequence < i.sequence
                      AND previous.state IN ('PENDING','LEASED')
                )
            ORDER BY j.due_at, r.raw_id
            FOR UPDATE OF j SKIP LOCKED LIMIT 1
            """, scope);
        await using var r = await query.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct))
            return null;

        var originalIssuer = r.GetString(11);
        var binding = r.IsDBNull(22) ? null : new CapturePackageBinding(r.GetString(22), r.GetString(23),
            r.GetString(24), r.GetString(25), r.GetString(26));
        var previous = r.IsDBNull(27) ? null : new CapturePackageBinding(r.GetString(27), r.GetString(28),
            r.GetString(29), r.GetString(30), originalIssuer);
        return new Claim(new CaptureParsingLease(scope, r.GetGuid(0), r.GetGuid(1), r.GetInt64(2), r.GetInt64(3),
            r.GetGuid(4), r.GetGuid(5), r.GetString(6), r.IsDBNull(7) ? null : r.GetGuid(7), r.GetGuid(8),
            r.GetGuid(9), r.GetInt32(10), originalIssuer, r.GetString(12), r.GetGuid(13), r.GetDateTime(14),
            r.IsDBNull(15) ? null : r.GetString(15), r.GetString(16), r.GetFieldValue<byte[]>(17),
            r.IsDBNull(18) ? Guid.Empty : r.GetGuid(18), r.GetInt32(19), r.GetInt32(20),
            r.IsDBNull(21) ? default : r.GetDateTime(21), binding, null), previous);
    }

    private static async Task<string?> CurrentSourceHoldAsync(NpgsqlTransaction tx, CaptureParsingLease lease, CancellationToken ct)
    {
        await using var command = Work(tx, """
            SELECT CASE
              WHEN c.current_state <> 'ACTIVE' OR c.current_version <> r.context_version OR v.state <> 'ACTIVE'
                THEN 'ORIGINAL_CONTEXT_SUPERSEDED'
              WHEN c.issuer <> coalesce(@issuer, c.issuer) THEN 'CAPTURE_CONTEXT_ISSUER_MISMATCH'
              WHEN r.command_id IS NOT NULL AND
                (e.raw_id IS NULL OR e.captured_at_utc <> (r.envelope->>'receivedAtUtc') OR
                  e.correlation_sha256 <> (r.envelope->>'correlationSha256')) THEN 'CAPTURE_TIMING_UNVERIFIED'
              WHEN r.command_id IS NOT NULL AND cmd.state <> 'COMPLETED' THEN 'CAPTURE_COMMAND_NOT_COMPLETED'
              WHEN EXISTS (
                  SELECT 1 FROM dc.captured_raw other
                  JOIN dc.raw_evidence_identity i USING (tenant_id,facility_id,raw_id)
                  WHERE other.tenant_id=r.tenant_id AND other.facility_id=r.facility_id AND other.raw_id<>r.raw_id
                    AND i.assignment_id=@assignment AND i.generation=@generation
                    AND other.source_message_id=r.source_message_id AND other.payload<>r.payload)
                THEN 'SOURCE_MID_CONFLICT'
              WHEN EXISTS (
                  SELECT 1 FROM dc.captured_raw other
                  JOIN dc.raw_evidence_identity i USING (tenant_id,facility_id,raw_id)
                  WHERE other.tenant_id=r.tenant_id AND other.facility_id=r.facility_id
                    AND i.assignment_id=@assignment AND i.generation=@generation AND i.sequence<@sequence
                    AND other.source_message_id=r.source_message_id AND other.payload=r.payload)
                THEN 'SOURCE_EVIDENCE_REPEATED'
              END
            FROM dc.captured_raw r
            JOIN dc.context_issuance c USING (tenant_id,facility_id,context_id)
            JOIN dc.context_issuance_version v ON (v.tenant_id,v.facility_id,v.context_id,v.version) =
                (r.tenant_id,r.facility_id,r.context_id,r.context_version)
            LEFT JOIN dc.capture_evidence e ON (e.tenant_id,e.facility_id,e.command_id,e.raw_id) =
                (r.tenant_id,r.facility_id,r.command_id,r.raw_id)
            LEFT JOIN dc.capture_command cmd ON (cmd.tenant_id,cmd.facility_id,cmd.command_id) =
                (r.tenant_id,r.facility_id,r.command_id)
            WHERE r.tenant_id=@tenant AND r.facility_id=@facility AND r.raw_id=@raw
            """, lease);
        command.Parameters.AddWithValue("assignment", lease.AssignmentId);
        command.Parameters.AddWithValue("generation", lease.Generation);
        command.Parameters.AddWithValue("sequence", lease.Sequence);
        command.Parameters.AddWithValue("issuer", NpgsqlDbType.Text, (object?)lease.Package?.Issuer ?? DBNull.Value);
        var value = await command.ExecuteScalarAsync(ct);
        return value is null ? "CAPTURE_ORIGINAL_BINDING_MISSING" : value as string;
    }

    private static async Task<bool> ExactPackageApprovedAsync(NpgsqlTransaction tx, CaptureParsingLease lease, CancellationToken ct)
    {
        await using var command = Work(tx, """
            SELECT EXISTS(
                SELECT 1 FROM dc.capture_parse_profile p JOIN dc.profile_lock base USING(tenant_id,facility_id,profile_lock)
                WHERE p.tenant_id=@tenant AND p.facility_id=@facility AND p.profile_lock=@profile
                    AND p.revoked_at IS NULL AND base.revoked_at IS NULL
                    AND p.parser_manifest_sha256=@manifest AND p.parser_package_sha256=@package
                    AND p.mapping_version=@mapping AND p.package_version=@version
                    AND (p.plugin_id,p.package_version,p.parser_manifest_sha256,p.parser_package_sha256,p.mapping_version,p.context_issuer) =
                        (base.plugin_id,base.package_version,base.manifest_sha256,base.parser_package_sha256,base.mapping_version,base.context_issuer)
                    AND p.context_issuer=@issuer
            )
            """, lease);
        command.Parameters.AddWithValue("issuer", lease.Package!.Issuer);
        return await command.ExecuteScalarAsync(ct) is true;
    }

    private static async Task<bool> OutputMatchesAsync(NpgsqlTransaction tx, CaptureParsingLease lease, Guid prior, string digest,
        CancellationToken ct)
    {
        await using var command = Work(tx, """
            SELECT output_sha256 FROM dc.capture_parse_candidate
            WHERE tenant_id=@tenant AND facility_id=@facility AND raw_id=@raw AND attempt_id=@prior
            """, lease);
        command.Parameters.AddWithValue("prior", prior);
        return await command.ExecuteScalarAsync(ct) is string previous && previous == digest;
    }

    private async Task RecordAttemptAsync(NpgsqlTransaction tx, CaptureParsingLease lease, string status, string code,
        CancellationToken ct)
    {
        await using var command = Work(tx, """
            INSERT INTO dc.capture_parse_attempt (tenant_id,facility_id,raw_id,attempt_id,attempt_number,profile_lock,
                parser_manifest_sha256,parser_package_sha256,mapping_version,parser_package_version,status,reason,started_at)
            VALUES (@tenant,@facility,@raw,@attempt,@number,@profile,@manifest,@package,@mapping,@version,@status,@code,@began);
            INSERT INTO dc.audit(tenant_id,facility_id,actor_id,resource_id,code)
            VALUES (@tenant,@facility,@actor,@raw,@code)
            """, lease);
        command.Parameters.AddWithValue("status", status);
        command.Parameters.AddWithValue("code", code);
        command.Parameters.AddWithValue("began", lease.StartedAt);
        command.Parameters.AddWithValue("actor", actorId);
        await command.ExecuteNonQueryAsync(ct);
    }

    private static async Task InsertCandidateAsync(NpgsqlTransaction tx, CaptureParsingLease lease,
        VerifiedCaptureCandidate candidate, CancellationToken ct)
    {
        await using var insert = Work(tx, """
            INSERT INTO dc.capture_parse_candidate(tenant_id,facility_id,raw_id,attempt_id,mode,command_id,
                session_id,context_id,issuance_id,context_version,context_issuer,correlation_sha256,source_message_id,
                source_status,right_lexeme,left_lexeme,payload_sha256,source_captured_at_utc,gateway_received_at_utc,
                cloud_received_at,receipt_id,output_sha256)
            VALUES (@tenant,@facility,@raw,@attempt,@mode,@command,@session,@context,@issuance,@revision,@issuer,
                @correlation,@mid,@status,@right,@left,@sha,@captured,@received,@cloud,@receipt,@output)
            """, lease);
        var origin = candidate.Source;
        insert.Parameters.AddWithValue("mode", origin.Mode);
        insert.Parameters.AddWithValue("command", NpgsqlDbType.Uuid, (object?)lease.CommandId ?? DBNull.Value);
        insert.Parameters.AddWithValue("session", lease.SessionId);
        insert.Parameters.AddWithValue("context", lease.ContextId);
        insert.Parameters.AddWithValue("issuance", Guid.Parse(origin.IssuanceId));
        insert.Parameters.AddWithValue("revision", origin.ContextVersion);
        insert.Parameters.AddWithValue("issuer", candidate.ContextIssuer);
        insert.Parameters.AddWithValue("correlation", origin.CorrelationSha256);
        insert.Parameters.AddWithValue("mid", origin.SourceMessageId);
        insert.Parameters.AddWithValue("status", origin.SourceStatus);
        insert.Parameters.AddWithValue("right", origin.RightLexeme);
        insert.Parameters.AddWithValue("left", origin.LeftLexeme);
        insert.Parameters.AddWithValue("sha", candidate.PayloadSha256);
        insert.Parameters.AddWithValue("captured", NpgsqlDbType.Text, (object?)lease.OriginalCaptureTime ?? DBNull.Value);
        insert.Parameters.AddWithValue("received", candidate.GatewayReceivedAtUtc);
        insert.Parameters.AddWithValue("cloud", lease.CloudReceivedAt);
        insert.Parameters.AddWithValue("receipt", lease.ReceiptId);
        insert.Parameters.AddWithValue("output", candidate.OutputSha256);
        await insert.ExecuteNonQueryAsync(ct);
    }

    private static async Task<bool> FinalizeAsync(NpgsqlTransaction tx, CaptureParsingLease lease,
        string state, string code, Guid? candidate, bool fresh, CancellationToken ct)
    {
        await using var command = Work(tx, """
            UPDATE dc.capture_parse_job SET state = @state, outcome_code = @code, failed_attempts = @failed,
                due_at = clock_timestamp() + @seconds * interval '1 second', lease_token = NULL,
                lease_started_at = NULL, lease_expires_at = NULL, lease_manifest_sha256 = NULL,
                lease_package_sha256 = NULL, lease_mapping_version = NULL, lease_package_version = NULL,
                candidate_attempt_id = coalesce(@candidate,candidate_attempt_id)
            WHERE tenant_id=@tenant AND facility_id=@facility AND raw_id=@raw AND lease_token=@attempt
                AND (NOT @fresh OR lease_expires_at > clock_timestamp())
            """, lease);
        command.Parameters.AddWithValue("state", state);
        command.Parameters.AddWithValue("code", code);
        command.Parameters.AddWithValue("seconds", state == "PENDING" ? 1 << Math.Clamp(lease.FailedAttempts - 1, 0, 4) : 0);
        command.Parameters.AddWithValue("candidate", NpgsqlDbType.Uuid, (object?)candidate ?? DBNull.Value);
        command.Parameters.AddWithValue("fresh", fresh);
        return await command.ExecuteNonQueryAsync(ct) == 1;
    }

    private static async Task ScopeAsync(NpgsqlTransaction tx, CaptureWorkerScope scope, CancellationToken ct)
    {
        await using var command = Scoped(tx, """
            SELECT set_config('dc.tenant_id',cast(@tenant AS text),true),
                set_config('dc.facility_id',cast(@facility AS text),true), dc.worker_has_scope(@tenant,@facility)
            """, scope);
        await using var row = await command.ExecuteReaderAsync(ct);
        if (!await row.ReadAsync(ct) || !row.GetBoolean(2))
            throw new InvalidOperationException("CAPTURE_WORKER_SCOPE_NOT_GRANTED");
    }

    private static NpgsqlCommand Scoped(NpgsqlTransaction tx, string sql, CaptureWorkerScope scope)
    {
        var cmd = new NpgsqlCommand(sql, tx.Connection, tx);
        cmd.Parameters.AddWithValue("tenant", scope.TenantId);
        cmd.Parameters.AddWithValue("facility", scope.FacilityId);
        return cmd;
    }

    private static NpgsqlCommand Work(NpgsqlTransaction tx, string sql, CaptureParsingLease lease)
    {
        var command = Scoped(tx, sql, lease.Scope);
        command.Parameters.AddWithValue("raw", lease.RawId);
        command.Parameters.AddWithValue("attempt", lease.AttemptId);
        command.Parameters.AddWithValue("number", lease.AttemptNumber);
        command.Parameters.AddWithValue("failed", lease.FailedAttempts);
        command.Parameters.AddWithValue("profile", lease.ProfileLockSha256);
        command.Parameters.AddWithValue("manifest", NpgsqlDbType.Text, (object?)lease.Package?.ManifestSha256 ?? DBNull.Value);
        command.Parameters.AddWithValue("package", NpgsqlDbType.Text, (object?)lease.Package?.ArchiveSha256 ?? DBNull.Value);
        command.Parameters.AddWithValue("mapping", NpgsqlDbType.Text, (object?)lease.Package?.MappingVersion ?? DBNull.Value);
        command.Parameters.AddWithValue("version", NpgsqlDbType.Text, (object?)lease.Package?.Version ?? DBNull.Value);
        return command;
    }

    private sealed record Claim(CaptureParsingLease Next, CapturePackageBinding? PreviousBinding);
}
