using System.Globalization;
using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static Task<Reply> ApproveCaptureCorrectionAsync(NpgsqlTransaction tx, Principal principal,
        Guid assertionId, CaptureCorrectionApproval request, string key, CancellationToken ct) =>
        IdempotentAsync(tx, principal, "capture.v2.correction_publication", key,
            new { assertionId, request }, () => ApproveCaptureCorrectionCoreAsync(tx, principal, assertionId, request, ct), ct);

    private static async Task<Reply> ApproveCaptureCorrectionCoreAsync(NpgsqlTransaction tx, Principal principal,
        Guid assertionId, CaptureCorrectionApproval request, CancellationToken ct)
    {
        var assertion = (await Rows(tx, """
            SELECT raw_id,request_sha256 FROM dc.capture_correction_assertion
            WHERE tenant_id=@tenant AND facility_id=@facility AND assertion_id=@assertion
            """, r => (Raw: r.GetGuid(0), Digest: r.GetString(1)), ct,
            Scope(principal, ("assertion", assertionId)))).SingleOrDefault();
        if (assertion.Raw == Guid.Empty || assertion.Digest != request.ExpectedAssertionSha256)
            return Reply.Error(409, "CAPTURE_CORRECTION_ASSERTION_STALE");

        var lane = (await Rows(tx, "SELECT dc.lock_capture_policy_lane(@tenant,@facility,@raw)",
            r => r.GetBoolean(0), ct, Scope(principal, ("raw", assertion.Raw)))).Single();
        if (!lane)
            return Reply.Error(409, "CAPTURE_CORRECTION_ASSERTION_STALE");

        var priorPublication = (await Rows(tx, """
            SELECT approver_id,assertion_sha256,reason,result_id,event_id,cursor,published_at
            FROM dc.capture_correction_publication
            WHERE tenant_id=@tenant AND facility_id=@facility AND assertion_id=@assertion
            FOR SHARE
            """, r => (Actor: r.GetGuid(0), Digest: r.GetString(1), Reason: r.GetString(2),
                Result: r.GetGuid(3), Event: r.GetGuid(4), Cursor: r.GetInt64(5), At: r.GetDateTime(6)), ct,
            Scope(principal, ("assertion", assertionId)))).SingleOrDefault();
        if (priorPublication.Actor != Guid.Empty)
            return priorPublication.Actor == principal.Actor && priorPublication.Digest == request.ExpectedAssertionSha256 &&
                   priorPublication.Reason == request.Reason
                ? Reply.Body(200, new { schemaVersion = "2.0", assertionId, resultId = priorPublication.Result,
                    revision = 2, eventId = priorPublication.Event,
                    cursor = priorPublication.Cursor.ToString(CultureInfo.InvariantCulture),
                    publishedAtUtc = WireJson.Utc(priorPublication.At), replay = true })
                : Reply.Error(409, "CAPTURE_CORRECTION_PUBLICATION_CONFLICT");

        var currentAssertion = (await Rows(tx, """
            SELECT a.context_id FROM dc.capture_correction_assertion a
            JOIN dc.context_issuance i ON (i.tenant_id,i.facility_id,i.context_id,i.issuance_id) =
                (a.tenant_id,a.facility_id,a.context_id,a.issuance_id)
            WHERE a.tenant_id=@tenant AND a.facility_id=@facility AND a.assertion_id=@assertion
                AND a.request_sha256=@digest AND i.current_state='ACTIVE' AND i.current_version=a.context_version
                AND i.correlation_sha256=a.correlation_sha256 AND i.issuer=a.issuer
            FOR SHARE OF a,i
            """, r => r.GetGuid(0), ct, Scope(principal, ("assertion", assertionId), ("digest", assertion.Digest)))).Count == 1;
        if (!currentAssertion)
            return Reply.Error(409, "CAPTURE_CORRECTION_ASSERTION_STALE");

        var evidence = await ReadCapturePolicyEvidenceAsync(tx, principal, assertion.Raw, ct);
        if (evidence is not { ParseState: "HELD", ParseCode: "SOURCE_REVISION_REVIEW_REQUIRED", Candidate: { } candidate } ||
            candidate.SourceStatus != "CORRECTED" || !evidence.BindingMatches || evidence.PayloadSha256 != candidate.PayloadSha256)
            return Reply.Error(409, "CAPTURE_CORRECTION_ASSERTION_STALE");

        var correctedSourceIsExact = (await Rows(tx, """
            SELECT count(*)
            FROM dc.capture_correction_assertion a
            JOIN dc.capture_parse_candidate c ON
                (c.tenant_id,c.facility_id,c.raw_id,c.attempt_id) = (a.tenant_id,a.facility_id,a.raw_id,a.attempt_id)
            JOIN dc.capture_parse_attempt attempt ON
                (attempt.tenant_id,attempt.facility_id,attempt.raw_id,attempt.attempt_id) =
                (c.tenant_id,c.facility_id,c.raw_id,c.attempt_id)
            JOIN dc.capture_parse_job job ON
                (job.tenant_id,job.facility_id,job.raw_id) = (c.tenant_id,c.facility_id,c.raw_id)
            JOIN dc.captured_raw raw ON
                (raw.tenant_id,raw.facility_id,raw.raw_id) = (c.tenant_id,c.facility_id,c.raw_id)
            JOIN dc.raw_evidence_identity lane ON
                (lane.tenant_id,lane.facility_id,lane.raw_id) = (raw.tenant_id,raw.facility_id,raw.raw_id)
            JOIN dc.context_issuance_version version ON
                (version.tenant_id,version.facility_id,version.context_id,version.version) =
                (a.tenant_id,a.facility_id,a.context_id,a.context_version)
            JOIN dc.capture_parse_profile profile ON
                (profile.tenant_id,profile.facility_id,profile.profile_lock) =
                (lane.tenant_id,lane.facility_id,lane.profile_lock)
            JOIN dc.profile_lock binding ON
                (binding.tenant_id,binding.facility_id,binding.profile_lock) =
                (profile.tenant_id,profile.facility_id,profile.profile_lock)
            WHERE a.tenant_id=@tenant AND a.facility_id=@facility AND a.assertion_id=@assertion
                AND a.raw_id=@raw AND a.attempt_id=@attempt AND a.payload_sha256=@payload
                AND a.candidate_sha256=c.output_sha256 AND a.candidate_sha256=@candidate
                AND a.source_evidence_sha256=version.source_evidence_sha256
                AND c.source_status='CORRECTED' AND c.mode='UNSOLICITED'
                AND job.state='HELD' AND job.outcome_code='SOURCE_REVISION_REVIEW_REQUIRED'
                AND job.candidate_attempt_id=c.attempt_id
                AND attempt.status='HELD' AND attempt.reason='SOURCE_REVISION_REVIEW_REQUIRED'
                AND (c.context_id,c.issuance_id,c.context_version,c.context_issuer,c.correlation_sha256) =
                    (a.context_id,a.issuance_id,a.context_version,a.issuer,a.correlation_sha256)
                AND (raw.context_id,raw.context_version,raw.session_id,raw.receipt_id,raw.source_message_id) =
                    (c.context_id,c.context_version,c.session_id,c.receipt_id,c.source_message_id)
                AND raw.envelope->>'payloadSha256'=@payload AND encode(sha256(raw.payload),'hex')=@payload
                AND lane.protocol='CAPTURE_V2' AND lane.assignment_id=@assignment AND lane.generation=@generation
                AND lane.gateway_id=@gateway AND lane.device_id=@device AND lane.profile_lock=@profile
                AND profile.plugin_id='dc.parser.sim-capture' AND profile.mapping_version='2.0.0'
                AND profile.revoked_at IS NULL AND binding.revoked_at IS NULL
                AND (attempt.mapping_version,attempt.parser_package_version,attempt.parser_manifest_sha256,
                    attempt.parser_package_sha256,c.context_issuer) =
                    (profile.mapping_version,profile.package_version,profile.parser_manifest_sha256,
                    profile.parser_package_sha256,profile.context_issuer)
            """, r => r.GetInt64(0), ct, Scope(principal, ("assertion", assertionId), ("raw", evidence.RawId),
                ("attempt", candidate.AttemptId), ("payload", evidence.PayloadSha256),
                ("candidate", candidate.CandidateSha256), ("assignment", evidence.AssignmentId),
                ("generation", evidence.Generation), ("gateway", evidence.GatewayId), ("device", evidence.DeviceId),
                ("profile", evidence.ProfileLock)))).Single() == 1;
        if (!correctedSourceIsExact)
            return Reply.Error(409, "CAPTURE_CORRECTION_ASSERTION_STALE");

        var latest = await LatestCaptureOutcomeAsync(tx, principal, evidence.RawId, ct);
        if (latest is { Disposition: "ELIGIBLE" or "REJECTED" })
            return Reply.Error(409, "CAPTURE_CORRECTION_ASSERTION_STALE");

        var proof = (await Rows(tx, """
            SELECT a.result_id,a.destination_id,a.route_id,a.event_id,a.revision,a.representation_sha256,
                a.handoff_id,a.application_receipt_id,a.cloud_acceptance_id,a.application_evidence_sha256,
                original.policy_id,original.policy_version,original.evaluator_id,original.reason_code,
                revision.representation
            FROM dc.capture_correction_assertion a
            JOIN dc.relay_application_receipt signed_receipt ON
                (signed_receipt.tenant_id,signed_receipt.facility_id,signed_receipt.route_id,signed_receipt.event_id) =
                (a.tenant_id,a.facility_id,a.route_id,a.event_id)
            JOIN dc.capture_result_event predecessor_event ON
                (predecessor_event.tenant_id,predecessor_event.facility_id,predecessor_event.destination_id,
                    predecessor_event.event_id,predecessor_event.result_id,predecessor_event.revision) =
                (a.tenant_id,a.facility_id,a.destination_id,a.event_id,a.result_id,a.revision)
            JOIN dc.capture_result_revision revision ON
                (revision.tenant_id,revision.facility_id,revision.destination_id,revision.result_id,revision.revision,
                    revision.representation_sha256) =
                (a.tenant_id,a.facility_id,a.destination_id,a.result_id,a.revision,a.representation_sha256)
            JOIN dc.relay_route relay ON
                (relay.tenant_id,relay.facility_id,relay.route_id,relay.destination_id) =
                (a.tenant_id,a.facility_id,a.route_id,a.destination_id)
            JOIN dc.destination destination ON
                (destination.tenant_id,destination.facility_id,destination.destination_id) =
                (a.tenant_id,a.facility_id,a.destination_id)
            JOIN dc.capture_technical_outcome original ON
                (original.tenant_id,original.facility_id,original.raw_id,original.evaluation_id) =
                (revision.tenant_id,revision.facility_id,revision.raw_id,revision.evaluation_id)
            WHERE a.tenant_id=@tenant AND a.facility_id=@facility AND a.assertion_id=@assertion
                AND a.request_sha256=@digest AND a.revision=1
                AND signed_receipt.outcome='APPLICATION_CONFIRMED'
                AND (signed_receipt.destination_id,signed_receipt.result_id,signed_receipt.revision) =
                    (a.destination_id,a.result_id,a.revision)
                AND signed_receipt.representation_sha256=a.representation_sha256
                AND signed_receipt.handoff_id=a.handoff_id AND signed_receipt.application_receipt_id=a.application_receipt_id
                AND signed_receipt.cloud_acceptance_id=a.cloud_acceptance_id
                AND signed_receipt.evidence_sha256=a.application_evidence_sha256
                AND predecessor_event.cursor>0 AND revision.correction_assertion_id IS NULL
                AND relay.enabled AND relay.capture_transport='PRIVATE_RELAY'
                AND destination.enabled AND destination.idempotent AND destination.capture_transport='PRIVATE_RELAY'
                AND original.disposition='ELIGIBLE'
            FOR SHARE OF a,signed_receipt,predecessor_event,revision,relay,destination,original
            """, r => new CorrectionPredecessor(r.GetGuid(0), r.GetGuid(1), r.GetGuid(2), r.GetGuid(3),
                r.GetInt32(4), r.GetString(5), r.GetGuid(6), r.GetGuid(7), r.GetGuid(8), r.GetString(9),
                r.GetGuid(10), r.GetInt32(11), r.GetGuid(12), r.GetString(13), r.GetFieldValue<byte[]>(14)), ct,
            Scope(principal, ("assertion", assertionId), ("digest", assertion.Digest)))).SingleOrDefault();
        if (proof is null || candidate.Context.ContextId != (await Rows(tx,
                "SELECT context_id FROM dc.capture_correction_assertion WHERE tenant_id=@tenant AND facility_id=@facility AND assertion_id=@assertion",
                r => r.GetGuid(0), ct, Scope(principal, ("assertion", assertionId)))).Single())
            return Reply.Error(409, "CAPTURE_CORRECTION_ASSERTION_STALE");

        var now = await CapturePolicyTimeAsync(tx, ct);
        var policies = await Rows(tx, """
            SELECT policy_id,version,destination_id,mode
            FROM dc.active_capture_technical_policy(@tenant,@facility,@device,@profile,@mapping,@issuer,@observed)
            """, r => (Id: r.GetGuid(0), Version: r.GetInt32(1), Destination: r.GetGuid(2), Mode: r.GetString(3)), ct,
            Scope(principal, ("device", evidence.DeviceId), ("profile", evidence.ProfileLock),
                ("mapping", candidate.MappingVersion), ("issuer", candidate.Context.Issuer), ("observed", now)));
        var manualPolicies = policies.Where(policy => policy.Mode == "MANUAL").ToArray();
        if (manualPolicies.Length != 1 || manualPolicies[0].Destination != proof.DestinationId)
            return Reply.Error(409, "CAPTURE_CORRECTION_POLICY_STALE");
        var manualPolicy = manualPolicies[0];

        var current = await ReadCurrentCaptureContextAsync(tx, principal, candidate.Context.ContextId, ct);
        if (current is not { IsActive: true } || current.Identity != candidate.Context)
            return Reply.Error(409, "CAPTURE_CORRECTION_ASSERTION_STALE");

        var evaluationId = Guid.NewGuid();
        var outcome = new CaptureOutcome(evaluationId, checked((latest?.Ordinal ?? 0) + 1), candidate.AttemptId,
            manualPolicy.Id, manualPolicy.Version, manualPolicy.Destination, "ELIGIBLE", "CAPTURE_CORRECTION_APPROVED",
            principal.Actor, null, null, null, current, now);

        var original = JsonSerializer.Deserialize<CanonicalCaptureV2>(proof.Representation, WireJson.Options);
        if (original is not { Revision: 1, Decision.Disposition: "TECHNICALLY_ELIGIBLE" })
            return Reply.Error(409, "CAPTURE_CORRECTION_ASSERTION_STALE");
        var lineage = new CanonicalCaptureCorrectionV2(assertionId, assertion.Digest, proof.RouteId,
            proof.DestinationId, proof.EventId, proof.ResultId, 1, proof.RepresentationSha256, proof.HandoffId,
            proof.ApplicationReceiptId, proof.CloudAcceptanceId, proof.ApplicationEvidenceSha256);
        var source = original.Source with
        {
            RawId = evidence.RawId,
            ReceiptId = evidence.ReceiptId,
            MessageId = candidate.SourceMessageId,
            Status = candidate.SourceStatus,
            Mode = candidate.Mode,
            CommandId = candidate.CommandId,
            DeviceSessionId = candidate.SessionId,
            GatewayId = evidence.GatewayId,
            DeviceId = evidence.DeviceId,
            AssignmentId = evidence.AssignmentId,
            AssignmentGeneration = evidence.Generation.ToString(CultureInfo.InvariantCulture),
            AcquisitionSequence = evidence.Sequence.ToString(CultureInfo.InvariantCulture),
            PayloadSha256 = evidence.PayloadSha256,
            ProfileLockSha256 = evidence.ProfileLock,
            ParseAttemptId = candidate.AttemptId,
            ParserPackageVersion = RequiredProvenance(candidate.ParserPackageVersion),
            ParserManifestSha256 = RequiredProvenance(candidate.ParserManifestSha256),
            ParserPackageSha256 = RequiredProvenance(candidate.ParserPackageSha256),
            MappingVersion = candidate.MappingVersion,
            CandidateSha256 = candidate.CandidateSha256,
            DeviceAssertedCapture = candidate.SourceCapturedAtUtc is { } asserted
                ? new("DEVICE_ASSERTED", asserted, "MILLISECOND") : new("UNAVAILABLE", null, null),
            GatewayReceivedAtUtc = candidate.GatewayReceivedAtUtc,
            CloudReceivedAtUtc = candidate.CloudReceivedAtUtc
        };
        var corrected = original with
        {
            Revision = 2,
            Panel = new("REFERENCE_CAPTURE", [
                CanonicalCaptureObservationV2.ReferenceDecimal(1, "R", "RIGHT", candidate.RightLexeme),
                CanonicalCaptureObservationV2.ReferenceDecimal(2, "L", "LEFT", candidate.LeftLexeme)
            ]),
            Source = source,
            Decision = original.Decision with
            {
                Disposition = CanonicalCaptureEventV2.CorrectedDisposition,
                EvaluationId = outcome.EvaluationId,
                EvidenceSha256 = evidence.PayloadSha256,
                PolicyId = manualPolicy.Id,
                PolicyVersion = manualPolicy.Version,
                EvaluatorId = principal.Actor,
                ReasonCode = outcome.ReasonCode,
                EvaluatedAtUtc = WireJson.Utc(now)
            },
            Correction = lineage
        };
        var representation = JsonSerializer.SerializeToUtf8Bytes(corrected, WireJson.Options);
        if (representation.Length > CanonicalCaptureEventV2.MaxRepresentationBytes)
            return Reply.Error(409, "CAPTURE_CORRECTION_ASSERTION_STALE");

        await InsertCaptureOutcomeAsync(tx, principal, evidence, outcome, ct);

        var routeLock = $"capture-cursor:{principal.Tenant:D}:{principal.Facility:D}:{proof.DestinationId:D}";
        await Execute(tx, "SELECT pg_advisory_xact_lock(hashtextextended(@route,0))", ct, ("route", routeLock));
        var cursor = (await Rows(tx, """
            SELECT COALESCE(MAX(cursor),0)+1 FROM dc.capture_result_event
            WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination
            """, r => r.GetInt64(0), ct, Scope(principal, ("destination", proof.DestinationId)))).Single();
        var eventId = Guid.NewGuid();
        var digest = WireJson.Sha256(representation);
        await Execute(tx, """
            INSERT INTO dc.capture_result_revision
                (tenant_id,facility_id,result_id,revision,raw_id,evaluation_id,destination_id,representation,
                    representation_sha256,correction_assertion_id)
            VALUES (@tenant,@facility,@result,2,@raw,@evaluation,@destination,@representation,@digest,@assertion)
            """, ct, Scope(principal, ("result", proof.ResultId), ("raw", evidence.RawId),
                ("evaluation", evaluationId), ("destination", proof.DestinationId), ("representation", representation),
                ("digest", digest), ("assertion", assertionId)));
        await Execute(tx, """
            INSERT INTO dc.capture_result_event
                (tenant_id,facility_id,destination_id,cursor,event_id,result_id,revision,created_at)
            VALUES (@tenant,@facility,@destination,@cursor,@event,@result,2,@created)
            """, ct, Scope(principal, ("destination", proof.DestinationId), ("cursor", cursor),
                ("event", eventId), ("result", proof.ResultId), ("created", now)));
        await Execute(tx, """
            INSERT INTO dc.capture_correction_publication
                (tenant_id,facility_id,assertion_id,approver_id,assertion_sha256,reason,raw_id,evaluation_id,
                    destination_id,result_id,event_id,cursor,published_at)
            VALUES (@tenant,@facility,@assertion,@actor,@digest,@reason,@raw,@evaluation,@destination,
                @result,@event,@cursor,@published)
            """, ct, Scope(principal, ("assertion", assertionId), ("actor", principal.Actor),
                ("digest", assertion.Digest), ("reason", request.Reason), ("raw", evidence.RawId),
                ("evaluation", evaluationId), ("destination", proof.DestinationId), ("result", proof.ResultId),
                ("event", eventId), ("cursor", cursor), ("published", now)));
        await AuditAsync(tx, principal, assertionId, "CAPTURE_CORRECTION_PUBLISHED", ct);
        return Reply.Body(201, new { schemaVersion = "2.0", assertionId, resultId = proof.ResultId,
            revision = 2, eventId, cursor = cursor.ToString(CultureInfo.InvariantCulture), publishedAtUtc = WireJson.Utc(now),
            replay = false });
    }

    private sealed record CorrectionPredecessor(Guid ResultId, Guid DestinationId, Guid RouteId, Guid EventId,
        int Revision, string RepresentationSha256, Guid HandoffId, Guid ApplicationReceiptId, Guid CloudAcceptanceId,
        string ApplicationEvidenceSha256, Guid PolicyId, int PolicyVersion, Guid EvaluatorId, string ReasonCode,
        byte[] Representation);
}
