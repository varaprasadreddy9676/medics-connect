using System.Globalization;
using System.Text;
using DeviceConnect.Contracts;
using DeviceConnect.Infrastructure.Postgres;
using Npgsql;

internal static class IngressLaneProgression
{
    internal static async Task VerifyAsync(NpgsqlConnection admin, string adminDsn, string runtimeDsn,
        Guid tenant, Guid facility, string gatewayFingerprint, RawEnvelope fixture)
    {
        var blocked = Lane("BLOCKED");
        var independent = Lane("INDEPENDENT");
        var appName = "dc-ingress-lanes-" + Guid.NewGuid().ToString("N");
        var options = new NpgsqlConnectionStringBuilder(runtimeDsn)
        {
            ApplicationName = appName,
            MaxPoolSize = 4,
            CommandTimeout = 12
        };
        await using var source = NpgsqlDataSource.Create(options.ConnectionString);
        var ingress = new IngressStore(source);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = deadline.Token;

        foreach (var lane in new[] { blocked, independent })
        {
            await using var seed = new NpgsqlCommand("""
                INSERT INTO dc.assignment (tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,profile_lock,active)
                VALUES (@tenant,@facility,@assignment,1,@gateway,@device,@profile,true)
                """, admin);
            BindLane(seed, tenant, facility, lane[0]);
            seed.Parameters.AddWithValue("gateway", Guid.Parse(fixture.GatewayId));
            seed.Parameters.AddWithValue("device", Guid.Parse(lane[0].DeviceId));
            seed.Parameters.AddWithValue("profile", fixture.ProfileLockSha256);
            await seed.ExecuteNonQueryAsync(ct);
        }

        // Use a separate connection for the lock so the admin can observe and check concurrent commits.
        await using var blocker = new NpgsqlConnection(adminDsn);
        await blocker.OpenAsync(ct);
        Task<IngestOutcome>? waiting = null;
        RawReceipt[] independentReceipts;
        try
        {
            await using var fence = await blocker.BeginTransactionAsync(ct);
            await using var applyLock = new NpgsqlCommand("""
                SELECT pg_backend_pid() FROM dc.assignment
                WHERE tenant_id=@tenant AND facility_id=@facility AND assignment_id=@assignment AND generation=1
                FOR UPDATE
                """, blocker, fence);
            BindLane(applyLock, tenant, facility, blocked[0]);
            if (await applyLock.ExecuteScalarAsync(ct) is not int blockerPid)
                throw new InvalidOperationException("The disposable fixture could not lock its exact acquisition lane.");

            waiting = ingress.IngestAsync(gatewayFingerprint, blocked[0], ct);
            using (var observation = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                observation.CancelAfter(TimeSpan.FromSeconds(5));
                while (!await IsBlockedByFixtureAsync(admin, appName, blockerPid, observation.Token))
                {
                    Check(!waiting.IsCompleted, "the held lane cannot commit before its row lock is released");
                    await Task.Delay(25, observation.Token);
                }
            }

            using var independentDeadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            independentDeadline.CancelAfter(TimeSpan.FromSeconds(5));
            independentReceipts =
            [
                RequireReceipt(await ingress.IngestAsync(gatewayFingerprint, independent[0], independentDeadline.Token), independent[0], 201),
                RequireReceipt(await ingress.IngestAsync(gatewayFingerprint, independent[1], independentDeadline.Token), independent[1], 201)
            ];
            await CheckDurableLaneAsync(admin, tenant, facility, independent, independentReceipts, independentDeadline.Token);
            Check(!waiting.IsCompleted && await IsBlockedByFixtureAsync(admin, appName, blockerPid, independentDeadline.Token),
                "the independent lane committed both exact receipts while the first lane was still blocked in PostgreSQL");
            await fence.RollbackAsync(ct);
        }
        catch
        {
            // The transaction above releases the lock before cleanup. Observe the outstanding task on failure.
            await deadline.CancelAsync();
            if (waiting is not null && await Task.WhenAny(waiting, Task.Delay(TimeSpan.FromSeconds(2))) == waiting)
                _ = waiting.Exception;
            throw;
        }

        var blockedReceipts = new[]
        {
            RequireReceipt(await waiting!, blocked[0], 201),
            RequireReceipt(await ingress.IngestAsync(gatewayFingerprint, blocked[1], ct), blocked[1], 201)
        };
        await CheckDurableLaneAsync(admin, tenant, facility, blocked, blockedReceipts, ct);

        // Replaying the exact originals must preserve receipts and leave both durable lane heads at sequence three.
        foreach (var (frames, receipts) in new[] { (blocked, blockedReceipts), (independent, independentReceipts) })
        {
            for (var index = 0; index < frames.Length; index++)
            {
                var replay = RequireReceipt(await ingress.IngestAsync(gatewayFingerprint, frames[index], ct), frames[index], 200);
                Check(replay == receipts[index], "exact retry preserves the original receipt");
            }
            await CheckDurableLaneAsync(admin, tenant, facility, frames, receipts, ct);
        }
        Console.WriteLine("PASS B01-06: independent same-gateway lane commits during a confirmed PostgreSQL lane lock; both lanes retain sequences 1–2.");
        return;

        RawEnvelope[] Lane(string name)
        {
            var assignment = Guid.NewGuid().ToString("D");
            var device = Guid.NewGuid().ToString("D");
            return [Frame(assignment, device, 1, name + "-1"), Frame(assignment, device, 2, name + "-2")];
        }

        RawEnvelope Frame(string assignment, string device, int sequence, string sourceId)
        {
            var payload = Encoding.ASCII.GetBytes($"DC1|MID={sourceId}|CTX=TEST-ORDER-1001|R=15.0|L=16.00\n");
            return fixture with
            {
                RawId = Guid.NewGuid().ToString("D"),
                AssignmentId = assignment,
                DeviceId = device,
                Sequence = sequence.ToString(CultureInfo.InvariantCulture),
                SourceMessageId = sourceId,
                ByteLength = payload.Length,
                PayloadSha256 = WireJson.Sha256(payload),
                PayloadBase64 = Convert.ToBase64String(payload)
            };
        }
    }

    private static async Task<bool> IsBlockedByFixtureAsync(NpgsqlConnection admin, string application, int blockerPid,
        CancellationToken ct)
    {
        await using var statement = new NpgsqlCommand("""
            SELECT EXISTS (
                SELECT 1 FROM pg_stat_activity
                WHERE datname=current_database() AND application_name=@application AND wait_event_type='Lock'
                    AND @blocker=ANY(pg_blocking_pids(pid))
            )
            """, admin);
        statement.Parameters.AddWithValue("application", application);
        statement.Parameters.AddWithValue("blocker", blockerPid);
        return await statement.ExecuteScalarAsync(ct) is true;
    }

    private static async Task CheckDurableLaneAsync(NpgsqlConnection admin, Guid tenant, Guid facility,
        RawEnvelope[] frames, RawReceipt[] receipts, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            SELECT r.sequence,r.raw_id,r.payload,p.receipt_id,a.expected_sequence,j.raw_id IS NOT NULL
            FROM dc.assignment a
            JOIN dc.raw_record r USING (tenant_id,facility_id,assignment_id,generation)
            LEFT JOIN dc.receipt p USING (tenant_id,facility_id,raw_id)
            LEFT JOIN dc.parse_job j USING (tenant_id,facility_id,raw_id)
            WHERE a.tenant_id=@tenant AND a.facility_id=@facility AND a.assignment_id=@assignment AND a.generation=1
            ORDER BY r.sequence
            """, admin);
        BindLane(command, tenant, facility, frames[0]);
        await using var rows = await command.ExecuteReaderAsync(ct);
        for (var index = 0; index < frames.Length; index++)
            Check(await rows.ReadAsync(ct) && rows.GetInt64(0) == index + 1 &&
                  rows.GetGuid(1) == Guid.Parse(frames[index].RawId) && !rows.IsDBNull(3) &&
                  rows.GetGuid(3) == Guid.Parse(receipts[index].ReceiptId) && rows.GetBoolean(5) &&
                  rows.GetFieldValue<byte[]>(2).AsSpan().SequenceEqual(frames[index].DecodePayload()) && rows.GetInt64(4) == 3,
                "exact raw IDs, bytes and receipts committed in sequence with the next expected head");
        Check(!await rows.ReadAsync(ct), "there are no duplicate or extra records for the lane");
    }

    private static void BindLane(NpgsqlCommand command, Guid tenant, Guid facility, RawEnvelope lane)
    {
        command.Parameters.AddWithValue("tenant", tenant);
        command.Parameters.AddWithValue("facility", facility);
        command.Parameters.AddWithValue("assignment", Guid.Parse(lane.AssignmentId));
    }

    private static RawReceipt RequireReceipt(IngestOutcome outcome, RawEnvelope frame, int status)
    {
        Check(outcome.Status == status && outcome.Receipt is { } receipt && receipt.Matches(frame),
            $"lane sequence {frame.Sequence} returned an exact receipt with HTTP outcome {status}");
        return outcome.Receipt!;
    }

    private static void Check(bool valid, string assertion)
    {
        if (!valid)
            throw new InvalidOperationException("Ingress lane progression: " + assertion);
    }
}
