using DeviceConnect.Cloud.CaptureWorker;
using DeviceConnect.Contracts;
using DeviceConnect.Infrastructure.Postgres;
using Npgsql;

internal static class CaptureOperatorSmoke
{
    internal static async Task ProveAsync(ReviewStore store, IngressStore edge, CaptureWorkerScope scope,
        Guid session, Guid context, string fingerprint, string postgres, Func<string, (string Name, object Value)[], Task> execute,
        Func<string, (string Name, object Value)[], Task<object?>> scalar, CancellationToken ct)
    {
        const string permission = "capture:request";
        var owner = new TokenActor("https://capture-operator.example.invalid", "ordering-operator", [permission], scope.FacilityId);
        var other = owner with { Subject = "other-operator" };
        var actor = Guid.NewGuid();
        (string Name, object Value)[] keys = [("tenant", scope.TenantId), ("facility", scope.FacilityId),
            ("session", session), ("context", context), ("actor", actor)];
        await execute("""
            INSERT INTO dc.control_principal (tenant_id,facility_id,actor_id,issuer,subject,actor_kind,allowed_scopes)
            VALUES (@tenant,@facility,@actor,@issuer,@owner,'HUMAN',ARRAY['capture:request']),
                (@tenant,@facility,@other_id,@issuer,@other,'HUMAN',ARRAY['capture:request'])
            """, [..keys, ("other_id", Guid.NewGuid()), ("issuer", owner.Issuer), ("owner", owner.Subject), ("other", other.Subject)]);
        async Task<Guid> Seed()
        {
            var id = Guid.NewGuid();
            await execute("""
                INSERT INTO dc.capture_command (tenant_id,facility_id,command_id,session_id,assignment_id,generation,gateway_id,
                    device_id,profile_lock,context_id,context_version,payload,signature,requested_at,deadline_at,state,version)
                SELECT tenant_id,facility_id,@command,session_id,assignment_id,generation,gateway_id,device_id,profile_lock,
                    @context,1,decode('01','hex'),decode(repeat('ab',256),'hex'),now(),now()+interval '1 minute','REQUESTED',1
                FROM dc.capture_session WHERE (tenant_id,facility_id,session_id)=(@tenant,@facility,@session);
                INSERT INTO dc.capture_command_event (tenant_id,facility_id,command_id,event_id,version,state,reason_code,actor_id,request_digest)
                VALUES (@tenant,@facility,@command,@command,1,'REQUESTED','OPERATOR_REQUEST',@actor,repeat('a',64));
                """, [..keys, ("command", id)]);
            return id;
        }
        Task<Reply> Read(Guid id, TokenActor caller) => store.ScopedAsync(caller, permission, "HUMAN",
            (tx, p) => ReviewStore.ReadCaptureOperatorCommandAsync(tx, p, id, ct), ct);
        Task<Reply> Cancel(Guid id, TokenActor caller, int version, string key) => store.ScopedAsync(caller, permission, "HUMAN",
            (tx, p) => ReviewStore.CancelCaptureOperatorCommandAsync(tx, p, id, new("2.0", version), key, ct), ct);
        Task<CaptureEdgeOutcome> Accept(Guid id) => edge.RecordCaptureStatusAsync(fingerprint, id,
            new("2.0", session.ToString("D"), Guid.NewGuid().ToString("D"), 1, "ACCEPTED", "OWNERSHIP_VERIFIED"), ct);

        var requested = await Seed();
        Check(State(await Read(requested, owner), 200) == "REQUESTED", "initiator reads stored command");
        Check((await Read(requested, other)).Status == 404 && (await Cancel(requested, other, 1, "other")).Status == 404,
            "different authorized operator cannot see or cancel the same-facility command");
        Check((await Read(requested, owner with { Scopes = ["ops:read"] })).Status == 403, "token scope required");
        Check((await Cancel(requested, owner, 2, "wrong-version")).Code == "CAPTURE_VERSION_CONFLICT", "wrong version refused");
        Check((await edge.CaptureQueueAsync(fingerprint, session, ct)).Any(item => item.CommandId == requested), "requested command queued");
        var original = await Cancel(requested, owner, 1, "early-cancel");
        var replay = await Cancel(requested, owner, 1, "early-cancel");
        Check(State(original, 201) == "CANCELLED" && State(replay, 200) == "CANCELLED" &&
            original.Payload!.Value.GetProperty("version").GetInt32() == 2 &&
            original.Payload!.Value.GetProperty("deadlineUtc").GetString() == replay.Payload!.Value.GetProperty("deadlineUtc").GetString(),
            "exact cancellation replay preserves time and version");
        Check((await edge.CaptureQueueAsync(fingerprint, session, ct)).All(item => item.CommandId != requested) &&
            (await Accept(requested)).Code == "CAPTURE_VERSION_CONFLICT", "cancellation removes queue entry and fences stale acceptance");

        var accepted = await Seed();
        Check((await Accept(accepted)).Status == 200 && State(await Read(accepted, owner), 200) == "ACCEPTED", "accepted status stays observable");
        Check((await Cancel(accepted, owner, 2, "accepted")).Code == "CAPTURE_TRANSITION_REFUSED", "accepted work cannot be cancelled");
        Check((await Cancel(accepted, owner, 1, "early-cancel")).Code == "IDEMPOTENCY_CONFLICT", "replay key binds the path command ID");

        var expired = await Seed();
        await execute("""
            UPDATE dc.capture_command SET requested_at=clock_timestamp()-interval '1 minute',deadline_at=clock_timestamp()-interval '1 second'
            WHERE command_id=@command
            """, [("command", expired)]);
        Check((await Cancel(expired, owner, 1, "expired")).Code == "CAPTURE_TRANSITION_REFUSED", "elapsed server deadline fences cancellation");
        Check((await Read(expired, owner)).Payload!.Value.GetProperty("deadlineElapsed").GetBoolean(),
            "the server reports an elapsed deadline while preserving the stored state");

        var unstarted = await Seed();
        Check((await Accept(unstarted)).Status == 200, "recovery fixture accepted");
        CaptureStatusV2 Report(int version, string state, string reason) =>
            new("2.0", session.ToString("D"), Guid.NewGuid().ToString("D"), version, state, reason);
        Check((await edge.RecordCaptureStatusAsync(fingerprint, unstarted, Report(2, "ARMED", "DEVICE_ARMED"), ct)).Status == 200,
            "recovery fixture armed");
        var execution = Report(3, "EXECUTING", "EXECUTION_RECORDED");
        var expiry = Report(3, "EXPIRED", "OWNERSHIP_LOST");
        Check((await edge.RecordCaptureStatusAsync(fingerprint, unstarted, expiry, ct)).Code == "CAPTURE_TRANSITION_REFUSED",
            "an active command cannot be expired early");
        await execute("""
            UPDATE dc.capture_command SET requested_at=clock_timestamp()-interval '1 minute',deadline_at=clock_timestamp()-interval '1 second'
            WHERE command_id=@command
            """, [("command", unstarted)]);
        Check((await edge.RecordCaptureStatusAsync(fingerprint, unstarted, execution, ct)).Status == 409,
            "the original execution cannot be newly accepted after its deadline");
        var final = await edge.RecordCaptureStatusAsync(fingerprint, unstarted, expiry, ct);
        var expiryReplay = await edge.RecordCaptureStatusAsync(fingerprint, unstarted, expiry, ct);
        Check(final is { Status: 200, Version: 4, State: "EXPIRED" } && expiryReplay is { Status: 200, Version: 4, State: "EXPIRED" } &&
            (await edge.RecordCaptureStatusAsync(fingerprint, unstarted, execution, ct)).Status == 409,
            "the exact expiry event is durable and prevents late execution");

        var blocked = await Seed();
        await using (var blocker = new NpgsqlConnection(postgres))
        {
            await blocker.OpenAsync(ct);
            await execute("UPDATE dc.capture_command SET deadline_at=clock_timestamp()+interval '3 seconds' WHERE command_id=@command",
                [("command", blocked)]);
            await using var fence = await blocker.BeginTransactionAsync(ct);
            await using var hold = new NpgsqlCommand("SELECT command_id FROM dc.capture_command WHERE command_id=@command FOR UPDATE", blocker, fence);
            hold.Parameters.AddWithValue("command", blocked);
            Check((Guid?)await hold.ExecuteScalarAsync(ct) == blocked, "fixture locked the original command");
            var late = Cancel(blocked, owner, 1, "blocked-until-expiry");
            using var observe = CancellationTokenSource.CreateLinkedTokenSource(ct);
            observe.CancelAfter(TimeSpan.FromSeconds(8));
            while (await scalar("SELECT EXISTS (SELECT FROM pg_stat_activity WHERE @pid=ANY(pg_blocking_pids(pid)))",
                [("pid", blocker.ProcessID)]) is not true)
                await Task.Delay(20, observe.Token);
            while (await scalar("SELECT deadline_at <= clock_timestamp() FROM dc.capture_command WHERE command_id=@command",
                [("command", blocked)]) is not true)
                await Task.Delay(20, observe.Token);
            await fence.RollbackAsync(ct);
            Check((await late).Code == "CAPTURE_TRANSITION_REFUSED", "waiting on a live command cannot carry cancellation past the deadline");
        }

        var contested = await Seed();
        var cancellation = Cancel(contested, owner, 1, "race");
        var acceptance = Accept(contested);
        await Task.WhenAll(cancellation, acceptance);
        Check((cancellation.Result.Status, acceptance.Result.Status) is (201, 409) or (409, 200), "racing accept and cancel have one winner");
        Check(await scalar("""
            SELECT (SELECT count(*) FROM dc.capture_command_event WHERE command_id=@race)=2
                AND (SELECT count(*) FROM dc.capture_command_event WHERE command_id=@cancel AND state='CANCELLED')=1
                AND (SELECT count(*) FROM dc.audit WHERE resource_id=@cancel AND actor_id=@actor AND code='SYNTHETIC_CAPTURE_CANCELLED')=1
            """, [("race", contested), ("cancel", requested), ("actor", actor)]) is true, "single durable event and audit");
        Console.WriteLine("PASS scoped capture status, early cancellation, durable replay and gateway acceptance fencing.");
    }

    private static string? State(Reply reply, int status)
    {
        Check(reply.Status == status, $"expected status {status}, received {reply.Status} ({reply.Code})");
        return reply.Payload!.Value.GetProperty("state").GetString();
    }

    private static void Check(bool value, string assertion)
    {
        if (!value)
            throw new InvalidOperationException("Capture operator fixture: " + assertion);
    }
}
