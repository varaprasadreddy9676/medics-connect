using System.Globalization;
using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static Task<Reply> RequestCaptureAsync(NpgsqlTransaction tx, Principal p, RequestCaptureV2 request,
        string idempotencyKey, CaptureSigner signer, CancellationToken ct) =>
        IdempotentAsync(tx, p, "capture.v2.request", idempotencyKey, request,
            () => CreateCaptureAsync(tx, p, request, signer, ct), ct);

    private static async Task<Reply> CreateCaptureAsync(NpgsqlTransaction tx, Principal p, RequestCaptureV2 request,
        CaptureSigner signer, CancellationToken ct)
    {
        var context = Guid.Parse(request.ContextId);
        var issuance = Guid.Parse(request.IssuanceId);
        var assignment = Guid.Parse(request.AssignmentId);
        var generation = Inputs.Number(request.Generation);
        var session = Guid.Parse(request.DeviceSessionId);

        var authority = (await Rows(tx, """
            SELECT * FROM dc.capture_request_authority(@tenant, @facility, @session, @assignment,
                @generation, @context, @issuance, @context_version)
            """, row => new CaptureAuthority(row.GetGuid(0), row.GetGuid(1), row.GetString(2), row.GetString(3),
                row.GetDateTime(4), row.GetDateTime(5)), ct, Scope(p, ("session", session), ("assignment", assignment),
            ("generation", generation), ("context", context), ("issuance", issuance),
            ("context_version", request.ContextVersion)))).SingleOrDefault();
        if (authority is null)
            return Reply.Error(422, "CAPTURE_AUTHORITY_NOT_VERIFIED");

        var deadline = DateTimeOffset.ParseExact(request.RequestedDeadlineUtc, WireJson.UtcFormat,
            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
        if (deadline <= authority.Observed || deadline - authority.Observed > TimeSpan.FromMinutes(5))
            return Reply.Error(422, "CAPTURE_DEADLINE_INVALID");

        if (deadline > authority.LeaseDeadline)
            deadline = authority.LeaseDeadline;
        if (deadline <= authority.Observed)
            return Reply.Error(422, "CAPTURE_SESSION_EXPIRED");

        var command = Guid.NewGuid();
        var body = new SignedCaptureV2("2.0", command, p.Tenant, p.Facility, authority.Gateway, authority.Device,
            assignment, request.Generation, session, context, issuance, request.ContextVersion,
            WireJson.Utc(authority.Observed), WireJson.Utc(deadline), authority.ProfileLock,
            authority.CorrelationSha256, CaptureV2.ReferenceAcquire);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(body, WireJson.Options);
        var signature = signer.Sign(bytes, authority.Observed, deadline);
        if (signature is null)
            return Reply.Error(503, "CAPTURE_SIGNER_UNAVAILABLE");

        await Execute(tx, """
            INSERT INTO dc.capture_command (tenant_id, facility_id, command_id, session_id, assignment_id, generation,
                gateway_id, device_id, profile_lock, context_id, context_version, payload, signature, requested_at,
                deadline_at, state, version)
            VALUES (@tenant, @facility, @command, @session, @assignment, @generation, @gateway, @device,
                @lock, @context, @context_version, @payload, @signature, @at, @deadline, 'REQUESTED', 1);
            INSERT INTO dc.capture_command_event (tenant_id, facility_id, command_id, event_id, version,
                state, reason_code, actor_id, request_digest)
            VALUES (@tenant, @facility, @command, @command, 1, 'REQUESTED', 'OPERATOR_REQUEST', @actor, @digest)
            """, ct, Scope(p, ("command", command), ("session", session), ("assignment", assignment),
            ("generation", generation), ("gateway", authority.Gateway), ("device", authority.Device),
            ("lock", authority.ProfileLock), ("context", context), ("context_version", request.ContextVersion),
            ("payload", bytes), ("signature", signature), ("at", authority.Observed), ("deadline", deadline),
            ("actor", p.Actor), ("digest", WireJson.Sha256(bytes))));
        await AuditAsync(tx, p, command, "SYNTHETIC_CAPTURE_REQUESTED", ct);
        return Reply.Body(201, new { commandId = command, version = 1, state = "REQUESTED", deadlineUtc = WireJson.Utc(deadline) });
    }

    private sealed record CaptureAuthority(Guid Gateway, Guid Device, string ProfileLock, string CorrelationSha256,
        DateTimeOffset Observed, DateTimeOffset LeaseDeadline);
}
