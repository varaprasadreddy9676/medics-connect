using System.Globalization;
using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;
using static DeviceConnect.Artifacts.ArtifactDb;

namespace DeviceConnect.Artifacts;

public sealed record ArtifactOutcome<T>(int Status, string Code, T? Value = default);
internal sealed record UploadRow(Guid Id, GatewayScope Scope, ArtifactInitV2 Envelope, Guid ObjectEpoch, string State,
    DateTime ExpiresAt, bool Expired, long ReservedCharge, DateTime? CleanedAt, Guid? LeaseToken, bool LeaseActive, string? ManifestSha256);
internal sealed record PartTicket(UploadRow Upload, ArtifactPartV2 Part, string? Version);
internal sealed record ArtifactPartRow(ArtifactPartV2 Part, string? Version);
internal sealed record CompletionTicket(UploadRow Upload, Guid Fence, ArtifactPartRow[] Parts);
internal sealed record CompletionClaim(CompletionTicket? Ticket, ArtifactReceiptV2? Receipt);
internal sealed record ExistingLane(Guid DeviceId, string ProfileLock, bool Active, long NextSequence);

public sealed class ArtifactIngressStore(NpgsqlDataSource db)
{
    public async Task<ArtifactOutcome<ArtifactUploadV2>> InitializeAsync(
        string fingerprint, ArtifactInitV2 request, CancellationToken cancellationToken)
    {
        if (!request.IsValid())
        {
            return Error<ArtifactUploadV2>(400, "INVALID_ARTIFACT_METADATA");
        }

        try
        {
            return await GatewayAsync(db, fingerprint, async (tx, scope) =>
            {
                if (request.GatewayId != scope.GatewayId.ToString("D"))
                {
                    return Error<ArtifactUploadV2>(403, "ASSIGNMENT_FORBIDDEN");
                }

                var lane = await LockLaneAsync(tx, scope, request, cancellationToken);
                if (lane is null)
                {
                    return Error<ArtifactUploadV2>(403, "ASSIGNMENT_FORBIDDEN");
                }

                var raw = Guid.Parse(request.RawId);
                var existing = await FindUploadAsync(tx, scope, raw, byRaw: true, forUpdate: true, cancellationToken);
                if (existing is not null && existing.Envelope != request)
                {
                    return Error<ArtifactUploadV2>(409, "RAW_ID_CONFLICT");
                }

                if (existing is { State: "COMMITTED" })
                {
                    return new ArtifactOutcome<ArtifactUploadV2>(200, "UPLOAD_ALREADY_RECEIPTED",
                        await WireUploadAsync(tx, existing, cancellationToken));
                }

                if (CheckActiveLane(lane, request) is { } failed)
                {
                    return Error<ArtifactUploadV2>(failed.Status, failed.Code);
                }

                if (await FindIdentityAsync(tx, scope, raw, cancellationToken) is not null)
                {
                    return Error<ArtifactUploadV2>(409, "RAW_ID_CONFLICT");
                }

                var head = await FindHeadUploadAsync(tx, scope, request, cancellationToken);
                if (head is { Expired: true })
                {
                    await CloseUploadAsync(tx, head, "EXPIRED", cancellationToken);
                    if (existing?.Id == head.Id)
                    {
                        existing = existing with { State = "EXPIRED" };
                    }

                    head = null;
                }

                if (head is not null)
                {
                    return head.Id == existing?.Id
                        ? new ArtifactOutcome<ArtifactUploadV2>(200, "UPLOAD_EXISTS", await WireUploadAsync(tx, head, cancellationToken))
                        : Error<ArtifactUploadV2>(409, "ARTIFACT_HEAD_RESERVED");
                }

                if (existing is { CleanedAt: null })
                {
                    return Error<ArtifactUploadV2>(410, "UPLOAD_CLEANUP_PENDING");
                }

                var charge = checked(request.ByteLength * 2);
                if (!await ReserveQuotaAsync(tx, scope.Site, charge, cancellationToken))
                {
                    return Error<ArtifactUploadV2>(429, "ARTIFACT_QUOTA_LIMIT");
                }

                var upload = existing?.Id ?? Guid.NewGuid();
                var epoch = Guid.NewGuid();
                if (existing is null)
                {
                    await ExecuteAsync(tx, """
                        INSERT INTO dc.artifact_upload (
                            tenant_id,facility_id,upload_id,raw_id,assignment_id,generation,sequence,gateway_id,device_id,
                            profile_lock,envelope,byte_length,artifact_sha256,media_type,object_epoch,reserved_charge,expires_at
                        ) VALUES (
                            @tenant,@facility,@upload,@raw,@assignment,@generation,@sequence,@gateway,@device,
                            @lock,@envelope::jsonb,@length,@sha,@media,@epoch,@charge,clock_timestamp()+interval '30 minutes'
                        )
                        """, cancellationToken, ForGateway(scope, ("upload", upload), ("raw", raw), ("assignment", Guid.Parse(request.AssignmentId)),
                            ("generation", Number(request.Generation)), ("sequence", Number(request.Sequence)), ("device", Guid.Parse(request.DeviceId)),
                            ("lock", request.ProfileLockSha256), ("envelope", JsonSerializer.Serialize(request, WireJson.Options)),
                            ("length", request.ByteLength), ("sha", request.ArtifactSha256), ("media", request.MediaType),
                            ("epoch", epoch), ("charge", charge)));
                }
                else
                {
                    await ExecuteAsync(tx, """
                        UPDATE dc.artifact_upload SET object_epoch=@epoch, state='OPEN', reserved_charge=@charge,
                            expires_at=clock_timestamp()+interval '30 minutes', manifest_sha256=NULL, cleaned_at=NULL
                        WHERE tenant_id=@tenant AND facility_id=@facility AND gateway_id=@gateway AND upload_id=@upload
                        """, cancellationToken, ForGateway(scope, ("upload", upload), ("epoch", epoch), ("charge", charge)));
                }

                await AuditAsync(tx, scope.Site, scope.GatewayId, raw, "ARTIFACT_UPLOAD_RESERVED", cancellationToken);
                var opened = (await FindUploadAsync(tx, scope, upload, false, false, cancellationToken))!;
                return new ArtifactOutcome<ArtifactUploadV2>(201, "UPLOAD_RESERVED", await WireUploadAsync(tx, opened, cancellationToken));
            }, cancellationToken);
        }
        catch (PostgresException error) when (error.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            return Error<ArtifactUploadV2>(409, "ARTIFACT_RESERVATION_CONFLICT");
        }
    }

    public Task<ArtifactOutcome<ArtifactUploadV2>> StatusAsync(string fingerprint, Guid uploadId, CancellationToken cancellationToken) =>
        GatewayAsync(db, fingerprint, async (tx, scope) =>
        {
            var upload = await FindUploadAsync(tx, scope, uploadId, false, false, cancellationToken);
            return upload is null
                ? Error<ArtifactUploadV2>(404, "NOT_FOUND")
                : new ArtifactOutcome<ArtifactUploadV2>(200, "UPLOAD_STATUS", await WireUploadAsync(tx, upload, cancellationToken));
        }, cancellationToken);

    public Task<ArtifactOutcome<ArtifactReceiptV2>> ReceiptAsync(string fingerprint, Guid rawId, CancellationToken cancellationToken) =>
        GatewayAsync(db, fingerprint, async (tx, scope) =>
        {
            var existing = await FindUploadAsync(tx, scope, rawId, true, false, cancellationToken);
            var receipt = existing is { State: "COMMITTED" } ? await FindReceiptAsync(tx, existing, cancellationToken) : null;
            return receipt is null ? Error<ArtifactReceiptV2>(404, "NOT_FOUND")
                : new ArtifactOutcome<ArtifactReceiptV2>(200, "DURABLE_RECEIVED", receipt);
        }, cancellationToken);

    internal Task<ArtifactOutcome<PartTicket>> ReservePartAsync(
        string fingerprint, Guid uploadId, ArtifactPartV2 proposed, CancellationToken cancellationToken) =>
        GatewayAsync(db, fingerprint, async (tx, gateway) =>
        {
            var (upload, lane) = await ReadForIntakeAsync(tx, gateway, uploadId, cancellationToken);
            if (CheckUpload<PartTicket>(upload, lane) is { } failure)
            {
                return failure;
            }

            var active = upload!;
            if (active.State != "OPEN")
            {
                return Error<PartTicket>(409, "UPLOAD_NOT_OPEN");
            }

            if (!proposed.IsValid() || proposed.ByteLength != ArtifactV2.ExpectedPartBytes(active.Envelope.ByteLength, proposed.PartNumber))
            {
                return Error<PartTicket>(422, "PART_LENGTH_MISMATCH");
            }

            var stored = await FindPartAsync(tx, active, proposed.PartNumber, cancellationToken);
            if (stored is not null)
            {
                return stored.Part == proposed ? new ArtifactOutcome<PartTicket>(200, "PART_EXISTS", new(active, proposed, stored.Version))
                    : Error<PartTicket>(409, "PART_IDENTITY_CONFLICT");
            }

            await ExecuteAsync(tx, """
                INSERT INTO dc.artifact_part (tenant_id,facility_id,upload_id,object_epoch,part_number,byte_length,part_sha256)
                VALUES (@tenant,@facility,@upload,@epoch,@part,@length,@sha)
                """, cancellationToken, ForUpload(active, ("part", proposed.PartNumber), ("length", proposed.ByteLength), ("sha", proposed.PartSha256)));
            return new ArtifactOutcome<PartTicket>(201, "PART_RESERVED", new(active, proposed, null));
        }, cancellationToken);

    internal Task<ArtifactOutcome<object>> StorePartAsync(
        string fingerprint, PartTicket permit, ArtifactObjectVersion version, CancellationToken cancellationToken) =>
        GatewayAsync(db, fingerprint, async (tx, gateway) =>
        {
            var (upload, lane) = await ReadForIntakeAsync(tx, gateway, permit.Upload.Id, cancellationToken);
            if (CheckUpload<object>(upload, lane) is { } failure)
            {
                return failure;
            }

            if (upload!.ObjectEpoch != permit.Upload.ObjectEpoch || upload.State != "OPEN")
            {
                return Error<object>(409, "UPLOAD_STATE_CHANGED");
            }

            var current = await FindPartAsync(tx, upload, permit.Part.PartNumber, cancellationToken);
            if (current is null || current.Part != permit.Part || (current.Version is not null && current.Version != version.Version) ||
                version.Key != ArtifactObjectKeys.Part(upload, permit.Part.PartNumber, permit.Part.PartSha256) ||
                version.ByteLength != permit.Part.ByteLength)
            {
                return Error<object>(409, "PART_STATE_CHANGED");
            }

            if (current.Version is null)
            {
                await ExecuteAsync(tx, """
                    UPDATE dc.artifact_part SET object_version=@version WHERE tenant_id=@tenant AND facility_id=@facility
                        AND upload_id=@upload AND object_epoch=@epoch AND part_number=@part AND object_version IS NULL
                    """, cancellationToken, ForUpload(upload, ("part", permit.Part.PartNumber), ("version", version.Version)));
            }

            return new ArtifactOutcome<object>(204, "PART_STAGED");
        }, cancellationToken);

    internal Task<ArtifactOutcome<CompletionClaim>> ClaimCompletionAsync(
        string fingerprint, Guid uploadId, ArtifactCompleteV2 request, CancellationToken cancellationToken) =>
        GatewayAsync(db, fingerprint, async (tx, scope) =>
        {
            var (upload, lane) = await ReadForIntakeAsync(tx, scope, uploadId, cancellationToken);
            if (upload is { State: "COMMITTED" })
            {
                if (upload.ManifestSha256 != request.ManifestSha256)
                {
                    return Error<CompletionClaim>(409, "MANIFEST_CONFLICT");
                }

                var stable = await FindReceiptAsync(tx, upload, cancellationToken);
                return stable is not null ? new ArtifactOutcome<CompletionClaim>(200, "DURABLE_RECEIVED", new(null, stable))
                    : Error<CompletionClaim>(503, "RECEIPT_UNAVAILABLE");
            }

            if (CheckUpload<CompletionClaim>(upload, lane) is { } failure)
            {
                return failure;
            }

            var active = upload!;
            if (active.ManifestSha256 is not null && active.ManifestSha256 != request.ManifestSha256)
            {
                return Error<CompletionClaim>(409, "MANIFEST_CONFLICT");
            }

            if (active.LeaseActive)
            {
                return Error<CompletionClaim>(409, "FINALIZATION_IN_PROGRESS");
            }

            var parts = await ReadPartsAsync(tx, active, cancellationToken);
            if (parts.Length != ArtifactV2.PartCount(active.Envelope.ByteLength) ||
                parts.Length != request.Parts.Length ||
                parts.Any(part => part.Version is null) || !parts.Select(part => part.Part).SequenceEqual(request.Parts))
            {
                return Error<CompletionClaim>(409, "MANIFEST_PARTS_INCOMPLETE_OR_MISMATCHED");
            }

            var fence = Guid.NewGuid();
            await ExecuteAsync(tx, """
                UPDATE dc.artifact_upload SET state='FINALIZING', manifest_sha256=@manifest,
                    completion_token=@token, completion_until=LEAST(expires_at,clock_timestamp()+interval '5 minutes')
                WHERE tenant_id=@tenant AND facility_id=@facility AND upload_id=@upload AND object_epoch=@epoch
                """, cancellationToken, ForUpload(active, ("manifest", request.ManifestSha256), ("token", fence)));
            return new ArtifactOutcome<CompletionClaim>(200, "FINALIZATION_CLAIMED",
                new(new CompletionTicket(active with { ManifestSha256 = request.ManifestSha256 }, fence, parts), null));
        }, cancellationToken);

    internal async Task<ArtifactOutcome<ArtifactReceiptV2>> CommitAsync(
        string fingerprint, CompletionTicket claim, ArtifactObjectVersion assembled, CancellationToken cancellationToken)
    {
        try
        {
            return await GatewayAsync(db, fingerprint, async (tx, scope) =>
            {
                var (upload, lane) = await ReadForIntakeAsync(tx, scope, claim.Upload.Id, cancellationToken);
                if (upload is { State: "COMMITTED" } && upload.ManifestSha256 == claim.Upload.ManifestSha256)
                {
                    var stable = await FindReceiptAsync(tx, upload, cancellationToken);
                    return stable is null ? Error<ArtifactReceiptV2>(503, "RECEIPT_UNAVAILABLE")
                        : new ArtifactOutcome<ArtifactReceiptV2>(200, "DURABLE_RECEIVED", stable);
                }

                if (CheckUpload<ArtifactReceiptV2>(upload, lane) is { } failure)
                {
                    return failure;
                }

                var active = upload!;
                if (active.State != "FINALIZING" || !active.LeaseActive || active.ObjectEpoch != claim.Upload.ObjectEpoch ||
                    active.LeaseToken != claim.Fence || active.ManifestSha256 != claim.Upload.ManifestSha256 ||
                    assembled.ByteLength != active.Envelope.ByteLength || assembled.Key != ArtifactObjectKeys.Final(active))
                {
                    return Error<ArtifactReceiptV2>(409, "FINALIZATION_FENCE_LOST");
                }

                var raw = Guid.Parse(active.Envelope.RawId);
                if (await FindIdentityAsync(tx, scope, raw, cancellationToken) is not null)
                {
                    return Error<ArtifactReceiptV2>(409, "RAW_ID_CONFLICT");
                }

                var receiptId = Guid.NewGuid();
                await ExecuteAsync(tx, """
                    INSERT INTO dc.raw_evidence_identity (
                        tenant_id,facility_id,raw_id,assignment_id,generation,sequence,gateway_id,device_id,profile_lock,protocol
                    ) VALUES (@tenant,@facility,@raw,@assignment,@generation,@sequence,@gateway,@device,@lock,'ARTIFACT_V2');
                    INSERT INTO dc.artifact_raw (tenant_id,facility_id,raw_id,upload_id,object_key,object_version,manifest_sha256)
                    VALUES (@tenant,@facility,@raw,@upload,@key,@version,@manifest);
                    INSERT INTO dc.artifact_receipt (tenant_id,facility_id,raw_id,receipt_id) VALUES (@tenant,@facility,@raw,@receipt);
                    INSERT INTO dc.artifact_scan_job (tenant_id,facility_id,raw_id) VALUES (@tenant,@facility,@raw);
                    UPDATE dc.assignment SET expected_sequence=@sequence+1
                    WHERE tenant_id=@tenant AND facility_id=@facility AND gateway_id=@gateway
                        AND assignment_id=@assignment AND generation=@generation
                    """, cancellationToken, ForGateway(scope, ("raw", raw), ("assignment", Guid.Parse(active.Envelope.AssignmentId)),
                        ("generation", Number(active.Envelope.Generation)), ("sequence", Number(active.Envelope.Sequence)),
                        ("device", Guid.Parse(active.Envelope.DeviceId)), ("lock", active.Envelope.ProfileLockSha256),
                        ("upload", active.Id), ("key", assembled.Key), ("version", assembled.Version),
                        ("manifest", active.ManifestSha256!), ("receipt", receiptId)));
                await CloseUploadAsync(tx, active, "COMMITTED", cancellationToken);
                await AuditAsync(tx, scope.Site, scope.GatewayId, raw, "ARTIFACT_DURABLE_RECEIVED", cancellationToken);
                var receipt = await FindReceiptAsync(tx, active, cancellationToken) ??
                    throw new IOException("The artifact receipt is not visible in its commit transaction.");
                return new ArtifactOutcome<ArtifactReceiptV2>(201, "DURABLE_RECEIVED", receipt);
            }, cancellationToken);
        }
        catch (PostgresException exception) when (exception.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            return Error<ArtifactReceiptV2>(409, "ARTIFACT_IDENTITY_CONFLICT");
        }
    }

    internal Task ReleaseCompletionAsync(string fingerprint, CompletionTicket claim, CancellationToken cancellationToken) =>
        GatewayAsync(db, fingerprint, (tx, scope) => ExecuteAsync(tx, """
            UPDATE dc.artifact_upload SET state='OPEN', completion_token=NULL, completion_until=NULL
            WHERE tenant_id=@tenant AND facility_id=@facility AND gateway_id=@gateway
                AND upload_id=@upload AND object_epoch=@epoch AND completion_token=@token AND state='FINALIZING'
            """, cancellationToken, ForGateway(scope, ("upload", claim.Upload.Id), ("epoch", claim.Upload.ObjectEpoch),
                ("token", claim.Fence))), cancellationToken);

    public Task<ArtifactOutcome<object>> AbortAsync(string fingerprint, Guid uploadId, CancellationToken cancellationToken) =>
        GatewayAsync(db, fingerprint, async (tx, scope) =>
        {
            var (upload, _) = await ReadForIntakeAsync(tx, scope, uploadId, cancellationToken);
            if (upload is null)
            {
                return Error<object>(404, "NOT_FOUND");
            }

            if (upload.State == "COMMITTED")
            {
                return Error<object>(409, "ARTIFACT_ALREADY_RECEIPTED");
            }

            if (upload.State is "OPEN" or "FINALIZING")
            {
                await CloseUploadAsync(tx, upload, "ABORTED", cancellationToken);
                await AuditAsync(tx, scope.Site, scope.GatewayId, Guid.Parse(upload.Envelope.RawId), "ARTIFACT_UPLOAD_ABORTED", cancellationToken);
            }

            return new ArtifactOutcome<object>(204, "UPLOAD_ABORTED");
        }, cancellationToken);

    internal static async Task CloseUploadAsync(NpgsqlTransaction tx, UploadRow upload, string state, CancellationToken cancellationToken)
    {
        var retained = state == "COMMITTED" ? upload.Envelope.ByteLength : 0L;
        await ExecuteAsync(tx, """
            UPDATE dc.artifact_upload SET state=@state, reserved_charge=reserved_charge-@retained,
                completion_token=NULL, completion_until=NULL
            WHERE tenant_id=@tenant AND facility_id=@facility AND upload_id=@upload AND object_epoch=@epoch;
            INSERT INTO dc.artifact_cleanup (tenant_id,facility_id,upload_id,object_epoch,due_at)
            VALUES (@tenant,@facility,@upload,@epoch,clock_timestamp()+interval '15 minutes')
            ON CONFLICT DO NOTHING
            """, cancellationToken, ForUpload(upload, ("state", state), ("retained", retained)));
        var quota = retained > 0 ? """
            UPDATE dc.artifact_quota SET reserved_bytes=reserved_bytes-@retained, retained_bytes=retained_bytes+@retained,
                active_uploads=active_uploads-1 WHERE tenant_id=@tenant
            """ : "UPDATE dc.artifact_quota SET active_uploads=active_uploads-1 WHERE tenant_id=@tenant";
        await ExecuteAsync(tx, quota, cancellationToken, Scoped(upload.Scope.Site, ("retained", retained)));
    }

    private static async Task<bool> ReserveQuotaAsync(NpgsqlTransaction tx, ArtifactSite site, long charge, CancellationToken cancellationToken) =>
        await ExecuteAsync(tx, """
            UPDATE dc.artifact_quota SET reserved_bytes=reserved_bytes+@charge, active_uploads=active_uploads+1
            WHERE tenant_id=@tenant AND active_uploads < upload_limit AND reserved_bytes+retained_bytes+@charge <= byte_limit
            """, cancellationToken, Scoped(site, ("charge", charge))) == 1;

    private static async Task<string?> FindIdentityAsync(NpgsqlTransaction tx, GatewayScope scope, Guid raw, CancellationToken cancellationToken)
    {
        await using var query = Command(tx, """
            SELECT protocol FROM dc.raw_evidence_identity
            WHERE tenant_id=@tenant AND facility_id=@facility AND gateway_id=@gateway AND raw_id=@raw
            """, ForGateway(scope, ("raw", raw)));
        return await query.ExecuteScalarAsync(cancellationToken) as string;
    }

    private static async Task<(UploadRow? Upload, ExistingLane? Lane)> ReadForIntakeAsync(
        NpgsqlTransaction tx, GatewayScope scope, Guid uploadId, CancellationToken cancellationToken)
    {
        var found = await FindUploadAsync(tx, scope, uploadId, false, false, cancellationToken);
        if (found is null)
        {
            return (null, null);
        }

        var lane = await LockLaneAsync(tx, scope, found.Envelope, cancellationToken);
        var current = await FindUploadAsync(tx, scope, uploadId, false, true, cancellationToken);
        return (current, lane);
    }

    private static ArtifactOutcome<T>? CheckUpload<T>(UploadRow? upload, ExistingLane? lane)
    {
        if (upload is null)
        {
            return Error<T>(404, "NOT_FOUND");
        }

        if (upload.Expired || upload.State == "EXPIRED")
        {
            return Error<T>(410, "UPLOAD_EXPIRED");
        }

        if (upload.State is not ("OPEN" or "FINALIZING"))
        {
            return Error<T>(409, "UPLOAD_NOT_OPEN");
        }

        var laneError = CheckActiveLane(lane, upload.Envelope);
        return laneError is { } error ? Error<T>(error.Status, error.Code) : null;
    }

    private static (int Status, string Code)? CheckActiveLane(ExistingLane? lane, ArtifactInitV2 request)
    {
        if (lane is null || lane.DeviceId.ToString("D") != request.DeviceId)
        {
            return (403, "ASSIGNMENT_FORBIDDEN");
        }

        if (!lane.Active)
        {
            return (409, "STALE_GENERATION");
        }

        if (lane.ProfileLock != request.ProfileLockSha256)
        {
            return (422, "PROFILE_LOCK_MISMATCH");
        }

        var sequence = Number(request.Sequence);
        return sequence > lane.NextSequence ? (409, "SEQUENCE_GAP") :
            sequence < lane.NextSequence ? (409, "SEQUENCE_CONFLICT") : null;
    }

    private static async Task<ExistingLane?> LockLaneAsync(
        NpgsqlTransaction tx, GatewayScope scope, ArtifactInitV2 request, CancellationToken cancellationToken)
    {
        await using var query = Command(tx, """
            SELECT device_id,profile_lock,active,expected_sequence FROM dc.assignment
            WHERE tenant_id=@tenant AND facility_id=@facility AND gateway_id=@gateway
                AND assignment_id=@assignment AND generation=@generation FOR UPDATE
            """, ForGateway(scope, ("assignment", Guid.Parse(request.AssignmentId)), ("generation", Number(request.Generation))));
        await using var row = await query.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken) ? new ExistingLane(row.GetGuid(0), row.GetString(1), row.GetBoolean(2), row.GetInt64(3)) : null;
    }

    private static Task<UploadRow?> FindUploadAsync(NpgsqlTransaction tx, GatewayScope scope, Guid id, bool byRaw,
        bool forUpdate, CancellationToken cancellationToken) =>
        ReadUploadAsync(tx, scope, byRaw ? "AND raw_id=@search" : "AND upload_id=@search",
            ForGateway(scope, ("search", id)), forUpdate, cancellationToken);

    private static Task<UploadRow?> FindHeadUploadAsync(NpgsqlTransaction tx, GatewayScope scope, ArtifactInitV2 request, CancellationToken cancellationToken) =>
        ReadUploadAsync(tx, scope, "AND assignment_id=@assignment AND generation=@generation AND state IN ('OPEN','FINALIZING')",
            ForGateway(scope, ("assignment", Guid.Parse(request.AssignmentId)), ("generation", Number(request.Generation))), true, cancellationToken);

    private static async Task<UploadRow?> ReadUploadAsync(NpgsqlTransaction tx, GatewayScope scope, string filter,
        (string, object)[] bindings, bool forUpdate, CancellationToken cancellationToken)
    {
        await using var query = Command(tx, UploadProjection + " " + """
            WHERE tenant_id=@tenant AND facility_id=@facility AND gateway_id=@gateway
            """ + " " + filter + (forUpdate ? " FOR UPDATE" : ""), bindings);
        await using var row = await query.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken) ? DecodeUpload(row, scope) : null;
    }

    internal const string UploadProjection = """
        SELECT upload_id,envelope::text,object_epoch,state,expires_at,expires_at<=clock_timestamp(),reserved_charge,
            cleaned_at,completion_token,COALESCE(completion_until>clock_timestamp(),false),manifest_sha256
        FROM dc.artifact_upload
        """;

    internal static UploadRow DecodeUpload(NpgsqlDataReader row, GatewayScope scope) =>
        new(row.GetGuid(0), scope, JsonSerializer.Deserialize<ArtifactInitV2>(row.GetString(1), WireJson.Options)!,
            row.GetGuid(2), row.GetString(3), row.GetDateTime(4), row.GetBoolean(5), row.GetInt64(6),
            row.IsDBNull(7) ? null : row.GetDateTime(7), row.IsDBNull(8) ? null : row.GetGuid(8), row.GetBoolean(9),
            row.IsDBNull(10) ? null : row.GetString(10));

    private static async Task<ArtifactPartRow?> FindPartAsync(
        NpgsqlTransaction tx, UploadRow upload, int part, CancellationToken cancellationToken)
    {
        await using var query = Command(tx, PartsProjection + " AND part_number=@part", ForUpload(upload, ("part", part)));
        await using var row = await query.ExecuteReaderAsync(cancellationToken);
        return await row.ReadAsync(cancellationToken) ? DecodePart(row) : null;
    }

    internal static async Task<ArtifactPartRow[]> ReadPartsAsync(NpgsqlTransaction tx, UploadRow upload, CancellationToken cancellationToken)
    {
        await using var query = Command(tx, PartsProjection + " ORDER BY part_number", ForUpload(upload));
        await using var row = await query.ExecuteReaderAsync(cancellationToken);
        var result = new List<ArtifactPartRow>();
        while (await row.ReadAsync(cancellationToken))
        {
            result.Add(DecodePart(row));
        }

        return result.ToArray();
    }

    private const string PartsProjection = """
        SELECT part_number,byte_length,part_sha256,object_version FROM dc.artifact_part
        WHERE tenant_id=@tenant AND facility_id=@facility AND upload_id=@upload AND object_epoch=@epoch
        """;

    private static ArtifactPartRow DecodePart(NpgsqlDataReader row) =>
        new(new ArtifactPartV2(row.GetInt32(0), row.GetInt32(1), row.GetString(2)), row.IsDBNull(3) ? null : row.GetString(3));

    private static async Task<ArtifactUploadV2> WireUploadAsync(NpgsqlTransaction tx, UploadRow upload, CancellationToken cancellationToken)
    {
        var known = await ReadPartsAsync(tx, upload, cancellationToken);
        return new ArtifactUploadV2("2.0", upload.Id.ToString("D"), upload.Envelope.RawId, upload.State, ArtifactV2.PartBytes,
            ArtifactV2.PartCount(upload.Envelope.ByteLength), WireJson.Utc(upload.ExpiresAt),
            known.Where(row => row.Version is not null).Select(row => row.Part).ToArray());
    }

    private static async Task<ArtifactReceiptV2?> FindReceiptAsync(NpgsqlTransaction tx, UploadRow upload, CancellationToken cancellationToken)
    {
        await using var query = Command(tx, """
            SELECT r.receipt_id,r.received_at,a.manifest_sha256 FROM dc.artifact_receipt r
            JOIN dc.artifact_raw a USING (tenant_id,facility_id,raw_id)
            WHERE r.tenant_id=@tenant AND r.facility_id=@facility AND a.upload_id=@upload AND r.raw_id=@raw
            """, ForUpload(upload, ("raw", Guid.Parse(upload.Envelope.RawId))));
        await using var row = await query.ExecuteReaderAsync(cancellationToken);
        var envelope = upload.Envelope;
        return await row.ReadAsync(cancellationToken) ? new ArtifactReceiptV2("2.0", row.GetGuid(0).ToString("D"),
            envelope.RawId, upload.Id.ToString("D"), envelope.AssignmentId, envelope.Generation, envelope.Sequence,
            "DURABLE_RECEIVED", envelope.ByteLength, envelope.ArtifactSha256, row.GetString(2), envelope.ProfileLockSha256,
            WireJson.Utc(row.GetDateTime(1))) : null;
    }

    internal static (string, object)[] ForUpload(UploadRow upload, params (string, object)[] args) =>
        ForGateway(upload.Scope, [("upload", upload.Id), ("epoch", upload.ObjectEpoch), ..args]);

    internal static ArtifactOutcome<T> Error<T>(int status, string code) => new(status, code);
    private static long Number(string canonical) => long.Parse(canonical, NumberStyles.None, CultureInfo.InvariantCulture);
}
