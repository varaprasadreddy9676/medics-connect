using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    internal static async Task<Reply> ReadCaptureOperatorCommandAsync(NpgsqlTransaction tx, Principal principal,
        Guid commandId, CancellationToken ct)
    {
        var current = await FindOwnedCaptureCommandAsync(tx, principal, commandId, ct);
        return current is null ? Reply.Error(404, "NOT_FOUND") : Reply.Body(200, current);
    }

    internal static Task<Reply> CancelCaptureOperatorCommandAsync(NpgsqlTransaction tx, Principal principal,
        Guid commandId, CancelOperatorCapture request, string key, CancellationToken ct)
    {
        var command = new { commandId, request.SchemaVersion, request.ExpectedVersion };
        return IdempotentAsync(tx, principal, "capture.v2.cancel_requested", key, command, async () =>
        {
            var digest = WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(command, WireJson.Options));
            var cancelled = (await Rows(tx, """
                SELECT command_version,deadline_utc FROM dc.cancel_requested_capture(
                    @tenant,@facility,@actor,@command,@expected,@event,@digest)
                """, row => new OperatorCaptureCommand(commandId, row.GetInt32(0), "CANCELLED", WireJson.Utc(row.GetDateTime(1))),
                ct, Scope(principal, ("actor", principal.Actor), ("command", commandId), ("expected", request.ExpectedVersion),
                    ("event", Guid.NewGuid()), ("digest", digest)))).SingleOrDefault();
            if (cancelled is not null)
            {
                await AuditAsync(tx, principal, commandId, "SYNTHETIC_CAPTURE_CANCELLED", ct);
                return Reply.Body(201, cancelled);
            }

            var current = await FindOwnedCaptureCommandAsync(tx, principal, commandId, ct);
            if (current is null)
                return Reply.Error(404, "NOT_FOUND");
            return Reply.Error(409, current.Version != request.ExpectedVersion
                ? "CAPTURE_VERSION_CONFLICT" : "CAPTURE_TRANSITION_REFUSED");
        }, ct);
    }

    private static async Task<OperatorCaptureStatus?> FindOwnedCaptureCommandAsync(NpgsqlTransaction tx,
        Principal principal, Guid commandId, CancellationToken ct) => (await Rows(tx, """
            SELECT command.version,command.state,command.deadline_at,command.deadline_at <= clock_timestamp()
            FROM dc.capture_command command
            JOIN dc.capture_command_event issued USING (tenant_id,facility_id,command_id)
            WHERE command.tenant_id=@tenant AND command.facility_id=@facility AND command.command_id=@command
                AND issued.event_id=command.command_id AND issued.version=1 AND issued.state='REQUESTED'
                AND issued.reason_code='OPERATOR_REQUEST' AND issued.actor_id=@actor
            """, row => new OperatorCaptureStatus(commandId, row.GetInt32(0), row.GetString(1), WireJson.Utc(row.GetDateTime(2)),
                row.GetBoolean(3)),
            ct, Scope(principal, ("actor", principal.Actor), ("command", commandId)))).SingleOrDefault();

    private sealed record OperatorCaptureCommand(Guid CommandId, int Version, string State, string DeadlineUtc);
    private sealed record OperatorCaptureStatus(Guid CommandId, int Version, string State, string DeadlineUtc, bool DeadlineElapsed);
}
