using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

namespace DeviceConnect.Infrastructure.Postgres;

public sealed record CaptureEdgeOutcome(int Status, string Code, int? Version = null, string? State = null);
public sealed record CaptureDelivery(Guid CommandId, int Version, string State, byte[] Content, byte[] DetachedCms);

public sealed partial class IngressStore
{
    public Task<CaptureEdgeOutcome> RegisterCaptureSessionAsync(string fingerprint, CaptureSessionV2 request, CancellationToken ct) =>
        InGatewayTransactionAsync<CaptureEdgeOutcome>(fingerprint, async (tx, gateway) =>
        {
            var session = Guid.Parse(request.DeviceSessionId);
            var assignment = Guid.Parse(request.AssignmentId);
            var generation = Parse(request.Generation);
            var lane = await LockLaneAsync(tx, gateway, assignment, generation, ct);
            if (lane is not { Active: true })
                return new(403, "CAPTURE_ASSIGNMENT_FORBIDDEN");

            await using var command = Command(tx, """
                INSERT INTO dc.capture_session
                    (tenant_id, facility_id, session_id, assignment_id, generation, gateway_id, device_id,
                     profile_lock, grant_sha256, lease_until)
                SELECT g.tenant_id, g.facility_id, @session, g.assignment_id, g.generation, g.gateway_id, g.device_id,
                    g.profile_lock, g.grant_sha256, least(g.active_until, clock_timestamp() + interval '45 seconds')
                FROM dc.authorized_ownership_grant g
                JOIN dc.capture_capability_grant p ON
                    (p.tenant_id,p.facility_id,p.profile_lock,p.device_id) = (g.tenant_id,g.facility_id,g.profile_lock,g.device_id)
                WHERE g.tenant_id = @tenant AND g.facility_id = @facility AND g.gateway_id = @gateway
                    AND g.gateway_cert_sha256 = @certificate AND g.grant_sha256 = @grant
                    AND g.assignment_id = @assignment AND g.generation = @generation
                    AND g.revoked_at IS NULL AND g.active_from <= clock_timestamp() AND g.active_until > clock_timestamp()
                    AND p.capability IN ('REFERENCE_ACQUIRE','REFERENCE_RECEIVE') AND p.disabled_at IS NULL
                    AND (p.capability = 'REFERENCE_ACQUIRE' OR NOT EXISTS (
                        SELECT 1 FROM dc.capture_capability_grant op
                        WHERE (op.tenant_id,op.facility_id,op.profile_lock,op.device_id) =
                            (p.tenant_id,p.facility_id,p.profile_lock,p.device_id)
                            AND op.capability = 'REFERENCE_ACQUIRE' AND op.disabled_at IS NULL
                    ))
                    AND NOT EXISTS (
                        SELECT 1 FROM dc.capture_session other
                        WHERE other.tenant_id = @tenant AND other.facility_id = @facility
                            AND other.assignment_id = @assignment AND other.generation = @generation
                            AND other.session_id <> @session AND other.lease_until > clock_timestamp()
                    )
                ON CONFLICT (tenant_id, facility_id, session_id) DO UPDATE SET lease_until = EXCLUDED.lease_until
                WHERE (dc.capture_session.assignment_id, dc.capture_session.generation, dc.capture_session.gateway_id,
                       dc.capture_session.grant_sha256) =
                    (EXCLUDED.assignment_id, EXCLUDED.generation, EXCLUDED.gateway_id, EXCLUDED.grant_sha256)
                RETURNING lease_until
                """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("gateway", gateway.Id),
                ("certificate", fingerprint), ("grant", request.GrantSha256), ("assignment", assignment),
                ("generation", generation), ("session", session));
            return await command.ExecuteScalarAsync(ct) is DateTime
                ? new(204, "CAPTURE_SESSION_ACTIVE")
                : new(409, "CAPTURE_SESSION_REFUSED");
        }, ct);

    public Task<IReadOnlyList<CaptureDelivery>> CaptureQueueAsync(string fingerprint, Guid session, CancellationToken ct) =>
        InGatewayTransactionAsync<IReadOnlyList<CaptureDelivery>>(fingerprint, async (tx, gateway) =>
        {
            await using var query = Command(tx, """
                SELECT c.command_id, c.version, c.state, c.payload, c.signature
                FROM dc.capture_command c
                JOIN dc.capture_session s USING (tenant_id, facility_id, session_id, gateway_id)
                JOIN dc.authorized_ownership_grant ow USING (tenant_id, facility_id, grant_sha256)
                JOIN dc.assignment a ON (c.tenant_id,c.facility_id,c.assignment_id,c.generation) =
                    (a.tenant_id,a.facility_id,a.assignment_id,a.generation)
                JOIN dc.context_issuance ctx ON (ctx.tenant_id,ctx.facility_id,ctx.context_id) =
                    (c.tenant_id,c.facility_id,c.context_id)
                WHERE c.tenant_id = @tenant AND c.facility_id = @facility AND c.gateway_id = @gateway
                    AND c.session_id = @session AND a.active AND ow.revoked_at IS NULL
                    AND ow.gateway_cert_sha256 = @certificate AND ow.active_until > clock_timestamp()
                    AND s.lease_until > clock_timestamp() AND c.deadline_at > clock_timestamp()
                    AND ctx.current_version = c.context_version AND ctx.current_state = 'ACTIVE'
                    AND c.state IN ('REQUESTED','ACCEPTED','ARMED')
                ORDER BY c.requested_at, c.command_id LIMIT 32
                """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("gateway", gateway.Id),
                ("session", session), ("certificate", fingerprint));
            await using var rows = await query.ExecuteReaderAsync(ct);
            var commands = new List<CaptureDelivery>();
            while (await rows.ReadAsync(ct))
                commands.Add(new(rows.GetGuid(0), rows.GetInt32(1), rows.GetString(2),
                    rows.GetFieldValue<byte[]>(3), rows.GetFieldValue<byte[]>(4)));
            return commands;
        }, ct);

    public Task<CaptureEdgeOutcome> RecordCaptureStatusAsync(string fingerprint, Guid commandId, CaptureStatusV2 request,
        CancellationToken ct) =>
        InGatewayTransactionAsync<CaptureEdgeOutcome>(fingerprint, async (tx, gateway) =>
        {
            var session = Guid.Parse(request.DeviceSessionId);
            var eventId = Guid.Parse(request.EventId);
            var digest = WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(request, WireJson.Options));
            (string State, int Version, bool BeforeDeadline, bool Active, bool Evidence) current;
            await using (var query = Command(tx, """
                SELECT c.state,c.version,c.deadline_at > clock_timestamp(),
                    (a.active AND s.lease_until > clock_timestamp() AND ow.revoked_at IS NULL
                     AND ow.active_until > clock_timestamp() AND ow.gateway_cert_sha256 = @certificate
                     AND ctx.current_state = 'ACTIVE' AND ctx.current_version = c.context_version),
                    EXISTS (SELECT 1 FROM dc.capture_evidence evidence
                        WHERE (evidence.tenant_id,evidence.facility_id,evidence.command_id) =
                            (c.tenant_id,c.facility_id,c.command_id))
                FROM dc.capture_command c
                JOIN dc.capture_session s USING (tenant_id,facility_id,session_id,gateway_id)
                JOIN dc.authorized_ownership_grant ow USING (tenant_id,facility_id,grant_sha256)
                JOIN dc.assignment a ON (a.tenant_id,a.facility_id,a.assignment_id,a.generation) =
                    (c.tenant_id,c.facility_id,c.assignment_id,c.generation)
                JOIN dc.context_issuance ctx ON (ctx.tenant_id,ctx.facility_id,ctx.context_id) =
                    (c.tenant_id,c.facility_id,c.context_id)
                WHERE c.tenant_id=@tenant AND c.facility_id=@facility AND c.gateway_id=@gateway
                    AND c.session_id=@session AND c.command_id=@command
                FOR UPDATE OF c
                """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("gateway", gateway.Id),
                ("session", session), ("command", commandId), ("certificate", fingerprint)))
            await using (var row = await query.ExecuteReaderAsync(ct))
            {
                if (!await row.ReadAsync(ct))
                    return new(404, "NOT_FOUND");
                current = (row.GetString(0), row.GetInt32(1), row.GetBoolean(2), row.GetBoolean(3), row.GetBoolean(4));
            }

            await using (var existing = Command(tx, """
                SELECT request_digest,version,state FROM dc.capture_command_event
                WHERE tenant_id=@tenant AND facility_id=@facility AND command_id=@command AND event_id=@event
                """, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("command", commandId), ("event", eventId)))
            await using (var row = await existing.ExecuteReaderAsync(ct))
            {
                if (await row.ReadAsync(ct))
                    return row.GetString(0) == digest
                        ? new(200, "CAPTURE_STATUS_REPLAY", row.GetInt32(1), row.GetString(2))
                        : new(409, "CAPTURE_STATUS_CONFLICT");
            }

            if (current.Version != request.ExpectedVersion || current.Version == int.MaxValue)
                return new(409, "CAPTURE_VERSION_CONFLICT");
            var authorized = current.Active && current.BeforeDeadline;
            var allowed = (current.State, request.State) switch
            {
                ("REQUESTED", "ACCEPTED") or ("ACCEPTED", "ARMED") or ("ARMED", "EXECUTING") => authorized,
                ("EXECUTING" or "UNCERTAIN", "COMPLETED") => current.Evidence,
                ("EXECUTING", "UNCERTAIN") => true,
                ("REQUESTED" or "ACCEPTED" or "ARMED", "EXPIRED") => !authorized,
                ("REQUESTED" or "ACCEPTED" or "ARMED", "FAILED") => true,
                _ => false
            };
            if (!allowed)
                return new(409, "CAPTURE_TRANSITION_REFUSED");

            var next = current.Version + 1;
            await ExecuteAsync(tx, """
                INSERT INTO dc.capture_command_event (tenant_id,facility_id,command_id,event_id,version,state,
                    reason_code,actor_id,request_digest)
                VALUES (@tenant,@facility,@command,@event,@version,@state,@reason,@gateway,@digest);
                UPDATE dc.capture_command SET state=@state,version=@version
                WHERE tenant_id=@tenant AND facility_id=@facility AND command_id=@command
                """, ct, ("tenant", gateway.Tenant), ("facility", gateway.Facility), ("command", commandId),
                ("event", eventId), ("version", next), ("state", request.State), ("reason", request.ReasonCode),
                ("gateway", gateway.Id), ("digest", digest));
            return new(200, "CAPTURE_STATUS_RECORDED", next, request.State);
        }, ct);
}
