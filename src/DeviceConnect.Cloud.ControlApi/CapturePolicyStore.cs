using DeviceConnect.Contracts;
using DeviceConnect.Domain;
using Npgsql;
using NpgsqlTypes;

internal sealed partial class ReviewStore
{
    internal static async Task<Reply> CapturePolicyDetailAsync(NpgsqlTransaction tx, Principal principal,
        Guid rawId, CancellationToken ct)
    {
        var input = await ReadCapturePolicyEvidenceAsync(tx, principal, rawId, ct);
        return input is null ? Reply.Error(404, "NOT_FOUND") :
            CapturePolicyReply(input, await LatestCaptureOutcomeAsync(tx, principal, rawId, ct), 200);
    }

    internal static Task<Reply> EvaluateCaptureAsync(NpgsqlTransaction tx, Principal principal, Guid rawId,
        string key, CaptureDecisionRequest? review, CancellationToken ct) =>
        IdempotentAsync(tx, principal, review is null ? "capture_evaluate" : "capture_review", key,
            new { rawId, review }, () => EvaluateCaptureCoreAsync(tx, principal, rawId, review, ct), ct);

    private static async Task<Reply> EvaluateCaptureCoreAsync(NpgsqlTransaction tx, Principal principal,
        Guid rawId, CaptureDecisionRequest? review, CancellationToken ct)
    {
        var lane = (await Rows(tx, "SELECT dc.lock_capture_policy_lane(@tenant,@facility,@raw)",
            r => r.GetBoolean(0), ct, Scope(principal, ("raw", rawId)))).Single();
        if (!lane || await ReadCapturePolicyEvidenceAsync(tx, principal, rawId, ct) is not { } input)
            return Reply.Error(404, "NOT_FOUND");

        var latest = await LatestCaptureOutcomeAsync(tx, principal, rawId, ct);
        if (latest is { Disposition: "ELIGIBLE" or "REJECTED" })
            return review is null ? CapturePolicyReply(input, latest, 200) : Reply.Error(409, "CAPTURE_REVIEW_STALE");

        if (input.ParseState is "PENDING" or "LEASED")
            return Reply.Error(409, "CAPTURE_PARSE_PENDING");

        if (review is not null && (latest is not { Disposition: "REVIEW_REQUIRED" } ||
                                  latest.EvaluationId.ToString("D") != review.EvaluationId))
            return Reply.Error(409, "CAPTURE_REVIEW_STALE");

        var (decision, policy, current, now) = await InspectCaptureAuthorityAsync(tx, principal, input, review, latest, ct);
        if (review is not null && decision.Disposition is not (TechnicalDisposition.Eligible or TechnicalDisposition.Rejected))
            return Reply.Error(409, decision.Reason);

        if (latest is not null && review is null && latest.AttemptId == input.Candidate?.AttemptId &&
            latest.PolicyId == decision.PolicyId && latest.PolicyVersion == decision.PolicyVersion &&
            latest.ReasonCode == decision.Reason)
            return CapturePolicyReply(input, latest, 200);

        var outcome = new CaptureOutcome(Guid.NewGuid(), checked((latest?.Ordinal ?? 0) + 1), input.Candidate?.AttemptId,
            decision.PolicyId, decision.PolicyVersion, policy?.Scope.DestinationId, DispositionCode(decision.Disposition),
            decision.Reason, principal.Actor, review is null ? null : latest?.EvaluationId, review?.Approve,
            review?.ReasonCode, current, now);
        await InsertCaptureOutcomeAsync(tx, principal, input, outcome, ct);
        if (outcome.Disposition == "ELIGIBLE")
            await AppendEligibleCaptureAsync(tx, principal, input, outcome, ct);
        await AuditAsync(tx, principal, rawId, "CAPTURE_TECH_" + outcome.Disposition, ct);
        return CapturePolicyReply(input, outcome, 201);
    }

    private static async Task<(EligibilityDecision Decision, ApprovedTechnicalPolicy? Policy, CurrentContext? Current, DateTimeOffset Now)>
        InspectCaptureAuthorityAsync(NpgsqlTransaction tx, Principal principal, CapturePolicyInput input,
            CaptureDecisionRequest? review, CaptureOutcome? latest, CancellationToken ct)
    {
        var now = await CapturePolicyTimeAsync(tx, ct);
        CurrentContext? current = null;
        (EligibilityDecision, ApprovedTechnicalPolicy?, CurrentContext?, DateTimeOffset) Hold(string reason) =>
            (new(TechnicalDisposition.Held, reason, null, null), null, current, now);

        if (input.ParseState == "HELD")
            return Hold(input.ParseCode ?? "CAPTURE_PARSER_HELD");
        if (input.ParseState != "DONE" || input.ParseCode != "AWAITING_POLICY" || input.Candidate is not { } candidate)
            return Hold("CAPTURE_CANDIDATE_UNAVAILABLE");
        if (!input.BindingMatches || input.PayloadSha256 != candidate.PayloadSha256)
            return Hold("CAPTURE_EVIDENCE_BINDING_MISMATCH");
        if (input.SourceHold is { } sourceHold)
            return Hold(sourceHold);

        current = await ReadCurrentCaptureContextAsync(tx, principal, candidate.Context.ContextId, ct);
        if (current is not { IsActive: true } || current.Identity != candidate.Context)
            return Hold("ORIGINAL_CONTEXT_SUPERSEDED");

        var package = (await Rows(tx, "SELECT dc.lock_capture_policy_package(@tenant,@facility,@raw,@attempt)",
            r => r.GetBoolean(0), ct, Scope(principal, ("raw", input.RawId), ("attempt", candidate.AttemptId)))).Single();
        if (!package)
            return Hold("CAPTURE_EXACT_PACKAGE_REFUSED");

        var policies = await Rows(tx, """
            SELECT policy_id,version,destination_id,mode,effective_from,expires_at
            FROM dc.active_capture_technical_policy(@tenant,@facility,@device,@profile,@mapping,@issuer,@observed)
            """, r => new ApprovedTechnicalPolicy(r.GetGuid(0), r.GetInt32(1),
                new(principal.Tenant, principal.Facility, input.DeviceId, input.ProfileLock, candidate.MappingVersion,
                    candidate.Context.Issuer, r.GetGuid(2)), PolicyMode(r.GetString(3)), r.GetDateTime(4), r.GetDateTime(5),
                DestinationAcceptsArtifactReferences: false), ct,
            Scope(principal, ("device", input.DeviceId), ("profile", input.ProfileLock),
                ("mapping", candidate.MappingVersion), ("issuer", candidate.Context.Issuer), ("observed", now)));
        if (policies.Count > 1)
            return Hold("CAPTURE_POLICY_AMBIGUOUS");

        var policy = policies.SingleOrDefault();
        now = await CapturePolicyTimeAsync(tx, ct);
        var scope = policy?.Scope ?? new(principal.Tenant, principal.Facility, input.DeviceId, input.ProfileLock,
            candidate.MappingVersion, candidate.Context.Issuer, Guid.Empty);
        var evidence = new AcquisitionEvidence(input.RawId, candidate.ParseVersion, scope, candidate.Context,
            AcquisitionAuthorityVerified: true, EvidenceIntegrity.Verified, EvidenceQuality.Clean,
            Status(candidate.SourceStatus), ArtifactScan.Absent);
        TechnicalReview? actualReview = null;
        if (review is not null)
        {
            if (latest is null || policy is null || latest.AttemptId != candidate.AttemptId ||
                latest.PolicyId != policy.PolicyId || latest.PolicyVersion != policy.Version ||
                latest.DestinationId != policy.Scope.DestinationId ||
                TechnicalEligibility.Evaluate(evidence, current, policy, null, now).Disposition != TechnicalDisposition.ReviewRequired)
                return Hold("CAPTURE_REVIEW_STALE");
            actualReview = new(input.RawId, candidate.ParseVersion, candidate.Context, principal.Actor, review.Approve);
        }
        return (TechnicalEligibility.Evaluate(evidence, current, policy, actualReview, now), policy, current, now);
    }

    private static async Task<CapturePolicyInput?> ReadCapturePolicyEvidenceAsync(NpgsqlTransaction tx,
        Principal principal, Guid rawId, CancellationToken ct) =>
        (await Rows(tx, """
            SELECT i.assignment_id,i.generation,i.sequence,i.gateway_id,i.device_id,i.profile_lock,
                r.receipt_id,r.payload,j.state,j.outcome_code,c.attempt_id,c.output_sha256,c.mode,c.command_id,
                c.session_id,c.context_id,c.issuance_id,c.context_version,c.context_issuer,c.correlation_sha256,
                c.source_message_id,c.source_status,c.right_lexeme,c.left_lexeme,c.payload_sha256,
                c.source_captured_at_utc,c.gateway_received_at_utc,c.cloud_received_at,a.attempt_number,
                a.parser_package_version,a.parser_manifest_sha256,a.parser_package_sha256,a.mapping_version,
                coalesce(c.command_id IS NOT DISTINCT FROM r.command_id AND c.session_id=r.session_id
                    AND c.context_id=r.context_id AND c.context_version=r.context_version
                    AND c.issuance_id::text=(r.envelope->>'issuanceId')
                    AND c.correlation_sha256=(r.envelope->>'correlationSha256')
                    AND c.source_message_id=r.source_message_id
                    AND c.gateway_received_at_utc=(r.envelope->>'receivedAtUtc')
                    AND c.payload_sha256=(r.envelope->>'payloadSha256')
                    AND c.receipt_id=r.receipt_id AND c.cloud_received_at=r.received_at
                    AND (r.command_id IS NOT NULL OR c.source_captured_at_utc IS NULL), false),
                CASE
                    WHEN EXISTS (
                        SELECT 1 FROM dc.captured_raw o JOIN dc.raw_evidence_identity oi USING (tenant_id,facility_id,raw_id)
                        WHERE (o.tenant_id,o.facility_id,oi.assignment_id,oi.generation,o.source_message_id)=
                            (r.tenant_id,r.facility_id,i.assignment_id,i.generation,r.source_message_id)
                            AND o.raw_id<>r.raw_id AND o.payload<>r.payload)
                    THEN 'SOURCE_MID_CONFLICT'
                    WHEN EXISTS (
                        SELECT 1 FROM dc.captured_raw o JOIN dc.raw_evidence_identity oi USING (tenant_id,facility_id,raw_id)
                        WHERE (o.tenant_id,o.facility_id,oi.assignment_id,oi.generation,o.source_message_id)=
                            (r.tenant_id,r.facility_id,i.assignment_id,i.generation,r.source_message_id)
                            AND oi.sequence<i.sequence AND o.payload=r.payload)
                    THEN 'SOURCE_EVIDENCE_REPEATED'
                    WHEN r.command_id IS NOT NULL AND cmd.state IS DISTINCT FROM 'COMPLETED'
                    THEN 'CAPTURE_COMMAND_NOT_COMPLETED'
                    WHEN r.command_id IS NOT NULL AND
                        (e.raw_id IS NULL OR e.correlation_sha256 IS DISTINCT FROM c.correlation_sha256 OR
                         e.captured_at_utc IS DISTINCT FROM c.source_captured_at_utc OR
                         e.captured_at_utc IS DISTINCT FROM c.gateway_received_at_utc)
                    THEN 'CAPTURE_TIMING_UNVERIFIED'
                END
            FROM dc.captured_raw r
            JOIN dc.raw_evidence_identity i USING (tenant_id,facility_id,raw_id)
            JOIN dc.capture_parse_job j USING (tenant_id,facility_id,raw_id)
            LEFT JOIN dc.capture_parse_candidate c ON (c.tenant_id,c.facility_id,c.raw_id,c.attempt_id) =
                (j.tenant_id,j.facility_id,j.raw_id,j.candidate_attempt_id)
            LEFT JOIN dc.capture_parse_attempt a ON (a.tenant_id,a.facility_id,a.raw_id,a.attempt_id) =
                (c.tenant_id,c.facility_id,c.raw_id,c.attempt_id)
            LEFT JOIN dc.capture_command cmd ON
                (cmd.tenant_id,cmd.facility_id,cmd.command_id,cmd.session_id,cmd.context_id,cmd.context_version,
                    cmd.assignment_id,cmd.generation,cmd.gateway_id,cmd.device_id,cmd.profile_lock) =
                (r.tenant_id,r.facility_id,r.command_id,r.session_id,r.context_id,r.context_version,
                    i.assignment_id,i.generation,i.gateway_id,i.device_id,i.profile_lock)
            LEFT JOIN dc.capture_evidence e ON (e.tenant_id,e.facility_id,e.command_id,e.raw_id) =
                (r.tenant_id,r.facility_id,r.command_id,r.raw_id)
            WHERE r.tenant_id=@tenant AND r.facility_id=@facility AND r.raw_id=@raw AND i.protocol='CAPTURE_V2'
            """, r => new CapturePolicyInput(rawId, r.GetGuid(0), r.GetInt64(1), r.GetInt64(2), r.GetGuid(3),
                r.GetGuid(4), r.GetString(5), r.GetGuid(6), WireJson.Sha256(r.GetFieldValue<byte[]>(7)),
                r.GetString(8), Text(r, 9), r.IsDBNull(10) ? null : new(r.GetGuid(10), r.GetString(11),
                    r.GetString(12), r.IsDBNull(13) ? null : r.GetGuid(13), r.GetGuid(14),
                    new(r.GetGuid(15), r.GetGuid(16), r.GetInt32(17), r.GetString(18)), r.GetString(19),
                    r.GetString(20), r.GetString(21), r.GetString(22), r.GetString(23), r.GetString(24),
                    Text(r, 25), r.GetString(26), WireJson.Utc(r.GetDateTime(27)), r.GetInt32(28), Text(r, 29),
                    Text(r, 30), Text(r, 31), Text(r, 32) ?? ""), r.GetBoolean(33), Text(r, 34)),
            ct, Scope(principal, ("raw", rawId)))).SingleOrDefault();

    private static async Task<CurrentContext?> ReadCurrentCaptureContextAsync(NpgsqlTransaction tx,
        Principal principal, Guid contextId, CancellationToken ct) =>
        (await Rows(tx, """
            SELECT c.context_id,c.issuance_id,c.current_version,c.issuer,c.current_state='ACTIVE'
                AND v.state='ACTIVE' AND v.source_evidence_sha256 ~ '^[0-9a-f]{64}$'
            FROM dc.context_issuance c
            JOIN dc.context_issuance_version v ON (v.tenant_id,v.facility_id,v.context_id,v.version) =
                (c.tenant_id,c.facility_id,c.context_id,c.current_version)
            WHERE c.tenant_id=@tenant AND c.facility_id=@facility AND c.context_id=@context
            FOR SHARE OF c
            """, r => new CurrentContext(new(r.GetGuid(0), r.GetGuid(1), r.GetInt32(2), r.GetString(3)), r.GetBoolean(4)),
            ct, Scope(principal, ("context", contextId)))).SingleOrDefault();

    private static async Task<CaptureOutcome?> LatestCaptureOutcomeAsync(NpgsqlTransaction tx,
        Principal principal, Guid rawId, CancellationToken ct) =>
        (await Rows(tx, """
            SELECT evaluation_id,ordinal,attempt_id,policy_id,policy_version,destination_id,disposition,reason_code,
                evaluator_id,review_of_evaluation,review_approved,review_reason_code,
                observed_context_id,observed_issuance_id,observed_context_version,observed_context_issuer,observed_context_active,
                recorded_at
            FROM dc.capture_technical_outcome
            WHERE tenant_id=@tenant AND facility_id=@facility AND raw_id=@raw
            ORDER BY ordinal DESC LIMIT 1
            """, r => new CaptureOutcome(r.GetGuid(0), r.GetInt32(1), r.IsDBNull(2) ? null : r.GetGuid(2),
                r.IsDBNull(3) ? null : r.GetGuid(3), r.IsDBNull(4) ? null : r.GetInt32(4),
                r.IsDBNull(5) ? null : r.GetGuid(5), r.GetString(6), r.GetString(7), r.GetGuid(8),
                r.IsDBNull(9) ? null : r.GetGuid(9), r.IsDBNull(10) ? null : r.GetBoolean(10), Text(r, 11),
                r.IsDBNull(12) ? null : new(new(r.GetGuid(12), r.GetGuid(13), r.GetInt32(14), r.GetString(15)), r.GetBoolean(16)),
                r.GetDateTime(17)),
            ct, Scope(principal, ("raw", rawId)))).SingleOrDefault();

    private static async Task InsertCaptureOutcomeAsync(NpgsqlTransaction tx, Principal principal,
        CapturePolicyInput input, CaptureOutcome outcome, CancellationToken ct)
    {
        await using var command = Command(tx, """
            INSERT INTO dc.capture_technical_outcome
                (tenant_id,facility_id,raw_id,evaluation_id,ordinal,attempt_id,evidence_sha256,candidate_sha256,policy_id,
                    policy_version,destination_id,disposition,reason_code,evaluator_id,review_of_evaluation,review_approved,
                    review_reason_code,observed_context_id,observed_issuance_id,observed_context_version,observed_context_issuer,
                    observed_context_active,recorded_at)
            VALUES (@tenant,@facility,@raw,@evaluation,@ordinal,@attempt,@evidence,@candidate,
                @policy,@version,@destination,@disposition,@reason,@actor,@review_of,@approved,@review_reason,
                @context,@issuance,@context_version,@context_issuer,@context_active,@observed)
            """, Scope(principal, ("raw", input.RawId), ("evaluation", outcome.EvaluationId), ("ordinal", outcome.Ordinal),
            ("evidence", input.PayloadSha256), ("disposition", outcome.Disposition), ("reason", outcome.ReasonCode),
            ("actor", principal.Actor), ("observed", outcome.RecordedAtUtc)));
        void Optional(string name, NpgsqlDbType type, object? value) =>
            command.Parameters.AddWithValue(name, type, value ?? DBNull.Value);
        Optional("attempt", NpgsqlDbType.Uuid, outcome.AttemptId);
        Optional("candidate", NpgsqlDbType.Text, input.Candidate?.CandidateSha256);
        Optional("policy", NpgsqlDbType.Uuid, outcome.PolicyId);
        Optional("version", NpgsqlDbType.Integer, outcome.PolicyVersion);
        Optional("destination", NpgsqlDbType.Uuid, outcome.DestinationId);
        Optional("review_of", NpgsqlDbType.Uuid, outcome.ReviewOfEvaluation);
        Optional("approved", NpgsqlDbType.Boolean, outcome.ReviewApproved);
        Optional("review_reason", NpgsqlDbType.Text, outcome.ReviewReasonCode);
        Optional("context", NpgsqlDbType.Uuid, outcome.CurrentContext?.Identity.ContextId);
        Optional("issuance", NpgsqlDbType.Uuid, outcome.CurrentContext?.Identity.IssuanceId);
        Optional("context_version", NpgsqlDbType.Integer, outcome.CurrentContext?.Identity.Version);
        Optional("context_issuer", NpgsqlDbType.Text, outcome.CurrentContext?.Identity.Issuer);
        Optional("context_active", NpgsqlDbType.Boolean, outcome.CurrentContext?.IsActive);
        await command.ExecuteNonQueryAsync(ct);
    }

    private static async Task<DateTimeOffset> CapturePolicyTimeAsync(NpgsqlTransaction tx, CancellationToken ct) =>
        (await Rows(tx, "SELECT clock_timestamp()::timestamptz(3)", r => new DateTimeOffset(r.GetDateTime(0)), ct)).Single();

    private static Reply CapturePolicyReply(CapturePolicyInput input, CaptureOutcome? outcome, int status) =>
        Reply.Body(status, new
        {
            schemaVersion = "2.0",
            input.RawId,
            input.AssignmentId,
            generation = input.Generation.ToString(System.Globalization.CultureInfo.InvariantCulture),
            sequence = input.Sequence.ToString(System.Globalization.CultureInfo.InvariantCulture),
            input.GatewayId,
            input.DeviceId,
            profileLockSha256 = input.ProfileLock,
            input.ReceiptId,
            input.PayloadSha256,
            input.ParseState,
            input.ParseCode,
            input.Candidate,
            outcome
        });

    private static string DispositionCode(TechnicalDisposition disposition) => disposition switch
    {
        TechnicalDisposition.Held => "HELD",
        TechnicalDisposition.ReviewRequired => "REVIEW_REQUIRED",
        TechnicalDisposition.Rejected => "REJECTED",
        TechnicalDisposition.Eligible => "ELIGIBLE",
        _ => throw new InvalidOperationException("Unsupported capture policy disposition.")
    };

    private static TechnicalPolicyMode PolicyMode(string value) => value switch
    {
        "MANUAL" => TechnicalPolicyMode.Manual,
        "VERIFIED_CONTEXT" => TechnicalPolicyMode.VerifiedContext,
        "EXCEPTION_REVIEW" => TechnicalPolicyMode.ExceptionReview,
        "ARTIFACT_ONLY" => TechnicalPolicyMode.ArtifactOnly,
        _ => throw new InvalidOperationException("Unsupported approved capture policy mode.")
    };

    private static SourceStatus Status(string value) => value switch
    {
        "FINAL" => SourceStatus.Final,
        "PRELIMINARY" => SourceStatus.Preliminary,
        "CORRECTED" => SourceStatus.Corrected,
        "QC" => SourceStatus.QualityControl,
        _ => SourceStatus.Unknown
    };

    private sealed record CapturePolicyInput(Guid RawId, Guid AssignmentId, long Generation, long Sequence,
        Guid GatewayId, Guid DeviceId, string ProfileLock, Guid ReceiptId, string PayloadSha256, string ParseState,
        string? ParseCode, CapturePolicyCandidate? Candidate, bool BindingMatches, string? SourceHold);

    private sealed record CapturePolicyCandidate(Guid AttemptId, string CandidateSha256, string Mode, Guid? CommandId,
        Guid SessionId, ContextIdentity Context, string CorrelationSha256, string SourceMessageId, string SourceStatus,
        string RightLexeme, string LeftLexeme, string PayloadSha256, string? SourceCapturedAtUtc, string GatewayReceivedAtUtc,
        string CloudReceivedAtUtc, int ParseVersion, string? ParserPackageVersion, string? ParserManifestSha256,
        string? ParserPackageSha256, string MappingVersion);

    private sealed record CaptureOutcome(Guid EvaluationId, int Ordinal, Guid? AttemptId, Guid? PolicyId,
        int? PolicyVersion, Guid? DestinationId, string Disposition, string ReasonCode, Guid EvaluatorId,
        Guid? ReviewOfEvaluation, bool? ReviewApproved, string? ReviewReasonCode, CurrentContext? CurrentContext,
        DateTimeOffset RecordedAtUtc);
}
