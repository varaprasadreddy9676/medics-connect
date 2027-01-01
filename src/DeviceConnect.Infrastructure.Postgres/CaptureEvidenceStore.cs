using System.Globalization;
using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

namespace DeviceConnect.Infrastructure.Postgres;

public sealed record CaptureEvidenceOutcome(int Status, string Code, CaptureEvidenceReceiptV2? Receipt = null);

public sealed partial class IngressStore
{
    public async Task<CaptureEvidenceOutcome> AcceptCaptureEvidenceAsync(string fingerprint, Guid? commandId,
        CaptureEvidenceEnvelopeV2 envelope, CancellationToken ct)
    {
        var (payload, frame) = envelope.Decode(commandId);
        try
        {
            return await InGatewayTransactionAsync(fingerprint,
                (tx, gateway) => AcceptCaptureCoreAsync(tx, gateway, commandId, envelope, payload, frame, ct), ct);
        }
        catch (PostgresException error) when (error.SqlState == PostgresErrorCodes.UniqueViolation &&
                                              error.ConstraintName is "raw_evidence_identity_pkey"
                                                  or "raw_evidence_identity_tenant_id_assignment_id_generation_sequ_key")
        {
            return new(409, "CAPTURE_EVIDENCE_IDENTITY_CONFLICT");
        }
    }

    public Task<CaptureEvidenceReceiptV2?> CaptureEvidenceReceiptAsync(string fingerprint, Guid rawId, CancellationToken ct) =>
        InGatewayTransactionAsync<CaptureEvidenceReceiptV2?>(fingerprint, async (tx, gateway) =>
        {
            var previous = await ReadCaptureEvidenceAsync(tx, gateway, rawId, ct);
            return previous is not null && previous.Envelope.GatewayId == gateway.Id.ToString()
                ? MakeCaptureReceipt(previous.Envelope, previous.Command, previous.ReceiptId, previous.ReceivedAt)
                : null;
        }, ct);

    private static async Task<CaptureEvidenceOutcome> AcceptCaptureCoreAsync(NpgsqlTransaction tx, Gateway gateway,
        Guid? commandId, CaptureEvidenceEnvelopeV2 envelope, byte[] payload, ReferenceCaptureFrameV2 frame,
        CancellationToken ct)
    {
        if (gateway.Id.ToString() != envelope.GatewayId)
            return new(403, "CAPTURE_ASSIGNMENT_FORBIDDEN");
        var assignment = Guid.Parse(envelope.AssignmentId);
        var generation = Parse(envelope.Generation);
        var sequence = Parse(envelope.Sequence);
        var lane = await LockLaneAsync(tx, gateway, assignment, generation, ct);
        if (lane is null || lane.Device.ToString() != envelope.DeviceId)
            return new(403, "CAPTURE_ASSIGNMENT_FORBIDDEN");

        var rawId = Guid.Parse(envelope.RawId);
        var old = await ReadCaptureEvidenceAsync(tx, gateway, rawId, ct);
        if (old is not null)
        {
            if (old.Envelope.GatewayId != gateway.Id.ToString())
                return new(403, "CAPTURE_ASSIGNMENT_FORBIDDEN");
            if (old.Command != commandId || old.Envelope != envelope || !old.Payload.AsSpan().SequenceEqual(payload))
                return new(409, "CAPTURE_EVIDENCE_IDENTITY_CONFLICT");
            return new(200, "DURABLE_RECEIVED", MakeCaptureReceipt(envelope, old.Command, old.ReceiptId, old.ReceivedAt));
        }

        if (!lane.Active)
            return new(409, "STALE_GENERATION");
        if (lane.ProfileLock != envelope.ProfileLockSha256)
            return new(422, "PROFILE_LOCK_MISMATCH");
        if (sequence != lane.ExpectedSequence)
            return new(409, sequence < lane.ExpectedSequence ? "SEQUENCE_CONFLICT" : "SEQUENCE_GAP");

        await using (var reserved = Command(tx, """
            SELECT EXISTS (
                SELECT 1 FROM dc.artifact_upload
                WHERE tenant_id=@tenant AND facility_id=@facility AND assignment_id=@assignment
                    AND generation=@generation AND sequence=@sequence AND state IN ('OPEN','FINALIZING')
                    AND expires_at > clock_timestamp()
            )
            """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("assignment", assignment),
            ("generation", generation), ("sequence", sequence)))
        {
            if (await reserved.ExecuteScalarAsync(ct) is true)
                return new(409, "ARTIFACT_HEAD_RESERVED");
        }

        var binding = await ExactCaptureBindingAsync(tx, gateway, assignment, generation, commandId, frame, ct);
        if (binding is null)
            return new(422, "CAPTURE_ORIGINAL_BINDING_MISMATCH");

        var duplicate = await SourceConflictAsync(tx, gateway, assignment, generation, commandId, frame, payload, ct);
        var capturedAt = DateTimeOffset.ParseExact(envelope.ReceivedAtUtc, WireJson.UtcFormat,
            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
        var capturedWithinSession = capturedAt <= binding.LeaseUntil &&
            (binding.RequestedAt is null || capturedAt >= binding.RequestedAt.Value) &&
            (binding.Deadline is null || capturedAt <= binding.Deadline.Value);
        var hold = duplicate ?? (!binding.ContextCurrent ? "ORIGINAL_CONTEXT_SUPERSEDED"
            : capturedWithinSession ? null : "CAPTURE_TIMING_UNVERIFIED");
        var receipt = await InsertCaptureRawAsync(tx, gateway, assignment, generation, sequence, rawId, lane.Device,
            commandId, envelope, payload, frame, hold, ct);
        return new(201, "DURABLE_RECEIVED", receipt);
    }

    private static async Task<StoredCaptureEvidence?> ReadCaptureEvidenceAsync(NpgsqlTransaction tx, Gateway gateway,
        Guid rawId, CancellationToken ct)
    {
        await using var query = Command(tx, """
            SELECT envelope,payload,command_id,receipt_id,received_at FROM dc.captured_raw
            WHERE tenant_id=@tenant AND facility_id=@facility AND raw_id=@raw
            """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("raw", rawId));
        await using var row = await query.ExecuteReaderAsync(ct);
        return await row.ReadAsync(ct)
            ? new(JsonSerializer.Deserialize<CaptureEvidenceEnvelopeV2>(row.GetString(0), WireJson.Options)!,
                row.GetFieldValue<byte[]>(1), row.IsDBNull(2) ? null : row.GetGuid(2), row.GetGuid(3), row.GetDateTime(4))
            : null;
    }

    private static async Task<CaptureBinding?> ExactCaptureBindingAsync(NpgsqlTransaction tx, Gateway gateway,
        Guid assignment, long generation, Guid? commandId, ReferenceCaptureFrameV2 frame, CancellationToken ct)
    {
        await using var query = Command(tx, """
            SELECT ctx.current_state='ACTIVE' AND ctx.current_version=@version, s.lease_until,
                cmd.requested_at,cmd.deadline_at
            FROM dc.capture_session s
            JOIN dc.authorized_ownership_grant ow ON (ow.tenant_id,ow.facility_id,ow.grant_sha256) =
                (s.tenant_id,s.facility_id,s.grant_sha256)
            JOIN dc.context_issuance ctx ON (ctx.tenant_id,ctx.facility_id,ctx.context_id) =
                (s.tenant_id,s.facility_id,@context)
            JOIN dc.context_issuance_version v ON (v.tenant_id,v.facility_id,v.context_id,v.version) =
                (ctx.tenant_id,ctx.facility_id,ctx.context_id,@version)
            JOIN dc.capture_capability_grant p ON (p.tenant_id,p.facility_id,p.profile_lock,p.device_id,p.capability) =
                (s.tenant_id,s.facility_id,s.profile_lock,s.device_id,@capability)
            LEFT JOIN dc.capture_command cmd ON (cmd.tenant_id,cmd.facility_id,cmd.command_id,cmd.session_id,
                cmd.context_id,cmd.context_version) =
                (s.tenant_id,s.facility_id,@command,s.session_id,ctx.context_id,v.version)
            WHERE s.tenant_id=@tenant AND s.facility_id=@facility AND s.gateway_id=@gateway
                AND s.assignment_id=@assignment AND s.generation=@generation AND s.session_id=@session
                AND ow.revoked_at IS NULL AND ow.active_until > clock_timestamp()
                AND p.disabled_at IS NULL AND ctx.issuance_id=@issuance AND ctx.correlation_sha256=@correlation
                AND (NOT @on_demand OR cmd.state IN ('EXECUTING','UNCERTAIN','COMPLETED'))
                AND dc.lock_approved_profile(@tenant, @facility, s.profile_lock)
            """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("gateway", gateway.Id),
            ("assignment", assignment), ("generation", generation), ("session", frame.DeviceSessionId),
            ("context", frame.ContextId), ("version", frame.ContextVersion), ("issuance", frame.IssuanceId),
            ("correlation", frame.CorrelationSha256), ("on_demand", commandId.HasValue),
            ("command", commandId ?? Guid.Empty), ("capability", commandId.HasValue ? CaptureV2.ReferenceAcquire : "REFERENCE_RECEIVE"));
        await using var row = await query.ExecuteReaderAsync(ct);
        return await row.ReadAsync(ct)
            ? new(row.GetBoolean(0), row.GetDateTime(1), row.IsDBNull(2) ? null : row.GetDateTime(2),
                row.IsDBNull(3) ? null : row.GetDateTime(3))
            : null;
    }

    private static async Task<string?> SourceConflictAsync(NpgsqlTransaction tx, Gateway gateway, Guid assignment,
        long generation, Guid? commandId, ReferenceCaptureFrameV2 frame, byte[] payload, CancellationToken ct)
    {
        await using var command = Command(tx, """
            WITH matching AS (
                SELECT r.payload FROM dc.captured_raw r
                JOIN dc.raw_evidence_identity i USING (tenant_id,facility_id,raw_id)
                WHERE r.tenant_id=@tenant AND r.facility_id=@facility AND i.assignment_id=@assignment
                    AND i.generation=@generation AND r.source_message_id=@mid
            )
            SELECT CASE WHEN EXISTS (SELECT 1 FROM matching WHERE payload <> @payload) THEN 'SOURCE_MID_CONFLICT'
                WHEN EXISTS (SELECT 1 FROM matching) OR EXISTS (
                    SELECT 1 FROM dc.capture_evidence e
                    WHERE e.tenant_id=@tenant AND e.facility_id=@facility AND e.command_id=@command
                ) THEN 'SOURCE_EVIDENCE_REPEATED' END
            """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("assignment", assignment),
            ("generation", generation), ("mid", frame.SourceMessageId), ("command", commandId ?? Guid.Empty),
            ("payload", payload));
        return await command.ExecuteScalarAsync(ct) as string;
    }

    private static async Task<CaptureEvidenceReceiptV2> InsertCaptureRawAsync(NpgsqlTransaction tx, Gateway gateway,
        Guid assignment, long generation, long sequence, Guid rawId, Guid device, Guid? commandId,
        CaptureEvidenceEnvelopeV2 envelope, byte[] payload, ReferenceCaptureFrameV2 frame, string? hold,
        CancellationToken ct)
    {
        var receipt = Guid.NewGuid();
        await ExecuteAsync(tx, """
            INSERT INTO dc.raw_evidence_identity (tenant_id,facility_id,raw_id,assignment_id,generation,
                sequence,gateway_id,device_id,profile_lock,protocol)
            VALUES (@tenant,@facility,@raw,@assignment,@generation,@sequence,@gateway,@device,@profile,'CAPTURE_V2');
            INSERT INTO dc.captured_raw (tenant_id,facility_id,raw_id,command_id,session_id,context_id,
                context_version,source_message_id,envelope,payload,receipt_id)
            VALUES (@tenant,@facility,@raw,NULLIF(@command,@nil),@session,@context,@context_version,
                @mid,CAST(@envelope AS jsonb),@payload,@receipt);
            INSERT INTO dc.capture_parse_job (tenant_id,facility_id,raw_id,state,outcome_code)
            VALUES (@tenant,@facility,@raw,@state,NULLIF(@hold,''));
            INSERT INTO dc.capture_evidence (tenant_id,facility_id,command_id,raw_id,captured_at_utc,correlation_sha256)
            SELECT @tenant,@facility,@command,@raw,@captured,@correlation
            WHERE @command <> @nil AND @hold NOT IN ('SOURCE_EVIDENCE_REPEATED','SOURCE_MID_CONFLICT');
            UPDATE dc.assignment SET expected_sequence=@next
            WHERE tenant_id=@tenant AND facility_id=@facility AND assignment_id=@assignment AND generation=@generation
            """, ct, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("raw", rawId),
            ("assignment", assignment), ("generation", generation), ("sequence", sequence), ("gateway", gateway.Id),
            ("device", device), ("profile", envelope.ProfileLockSha256), ("command", commandId ?? Guid.Empty),
            ("nil", Guid.Empty), ("session", frame.DeviceSessionId), ("context", frame.ContextId),
            ("context_version", frame.ContextVersion), ("mid", frame.SourceMessageId),
            ("envelope", JsonSerializer.Serialize(envelope, WireJson.Options)), ("payload", payload), ("receipt", receipt),
            ("state", hold is null ? "PENDING" : "HELD"), ("hold", hold ?? ""), ("captured", envelope.ReceivedAtUtc),
            ("correlation", frame.CorrelationSha256), ("next", sequence + 1));

        await AuditAsync(tx, gateway, rawId, hold is null ? "CAPTURE_DURABLE_RECEIVED" : "CAPTURE_EVIDENCE_HELD", ct);
        var stored = (await ReadCaptureEvidenceAsync(tx, gateway, rawId, ct))!;
        return MakeCaptureReceipt(envelope, commandId, receipt, stored.ReceivedAt);
    }

    private static CaptureEvidenceReceiptV2 MakeCaptureReceipt(CaptureEvidenceEnvelopeV2 raw, Guid? commandId,
        Guid receipt, DateTime receivedAt) =>
        new("2.0", receipt.ToString("D"), commandId?.ToString("D"), raw.RawId, raw.AssignmentId, raw.Generation,
            raw.Sequence, "DURABLE_RECEIVED", raw.PayloadSha256, raw.ByteLength, raw.ProfileLockSha256, WireJson.Utc(receivedAt));

    private sealed record StoredCaptureEvidence(CaptureEvidenceEnvelopeV2 Envelope, byte[] Payload, Guid? Command,
        Guid ReceiptId, DateTime ReceivedAt);
    private sealed record CaptureBinding(bool ContextCurrent, DateTimeOffset LeaseUntil, DateTimeOffset? RequestedAt,
        DateTimeOffset? Deadline);
}
