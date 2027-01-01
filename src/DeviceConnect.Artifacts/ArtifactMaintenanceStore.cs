using DeviceConnect.Contracts;
using Npgsql;
using static DeviceConnect.Artifacts.ArtifactDb;
using static DeviceConnect.Artifacts.ArtifactIngressStore;

namespace DeviceConnect.Artifacts;

internal sealed record ScanLease(
    ArtifactSite Site, Guid RawId, Guid Fence, int Attempts, ArtifactObjectVersion Version, string Sha256, string MediaType);
internal sealed record CleanupLease(UploadRow Upload, Guid Fence, ArtifactPartRow[] Parts, bool FinalUnreferenced);
public sealed record ArtifactVerification(Guid RawId, bool Valid, string Code);

public sealed class ArtifactMaintenanceStore(NpgsqlDataSource db)
{
    internal Task<ScanLease?> ClaimScanAsync(ArtifactSite site, CancellationToken cancellationToken) =>
        SiteAsync<ScanLease?>(db, site, async tx =>
        {
            await using var pick = Command(tx, """
                SELECT j.raw_id,j.attempt_count,a.object_key,a.object_version,u.byte_length,u.artifact_sha256,u.media_type
                FROM dc.artifact_scan_job AS j
                JOIN dc.artifact_raw AS a USING (tenant_id,facility_id,raw_id)
                JOIN dc.artifact_upload AS u USING (tenant_id,facility_id,upload_id,raw_id)
                WHERE j.tenant_id=@tenant AND j.facility_id=@facility AND
                    ((j.state='PENDING' AND j.due_at<=clock_timestamp()) OR (j.state='LEASED' AND j.lease_until<=clock_timestamp()))
                ORDER BY j.due_at,j.raw_id FOR UPDATE OF j SKIP LOCKED LIMIT 1
                """, Scoped(site));
            ScanLease selected;
            await using (var row = await pick.ExecuteReaderAsync(cancellationToken))
            {
                if (!await row.ReadAsync(cancellationToken))
                {
                    return null;
                }

                selected = new ScanLease(site, row.GetGuid(0), Guid.NewGuid(), row.GetInt32(1) + 1,
                    new ArtifactObjectVersion(row.GetString(2), row.GetString(3), row.GetInt64(4)), row.GetString(5), row.GetString(6));
            }

            if (selected.Attempts > 5)
            {
                await ExecuteAsync(tx, """
                    UPDATE dc.artifact_scan_job SET state='HELD', outcome_code='SCAN_ATTEMPTS_EXHAUSTED', lease_token=NULL, lease_until=NULL
                    WHERE tenant_id=@tenant AND facility_id=@facility AND raw_id=@raw
                    """, cancellationToken, Scoped(site, ("raw", selected.RawId)));
                return null;
            }

            await ExecuteAsync(tx, """
                UPDATE dc.artifact_scan_job SET state='LEASED', outcome_code='SCAN_PENDING', attempt_count=@attempt,
                    lease_token=@fence, lease_until=clock_timestamp()+interval '3 minutes'
                WHERE tenant_id=@tenant AND facility_id=@facility AND raw_id=@raw
                """, cancellationToken, Scoped(site, ("raw", selected.RawId), ("attempt", selected.Attempts), ("fence", selected.Fence)));
            return selected;
        }, cancellationToken);

    internal Task<bool> FinishScanAsync(ScanLease lease, ArtifactScanDecision result, Guid worker, CancellationToken cancellationToken) =>
        SiteAsync(db, lease.Site, async tx =>
        {
            var state = result == ArtifactScanDecision.Clean ? "CLEAN" :
                result == ArtifactScanDecision.TemporarilyUnavailable && lease.Attempts < 5 ? "PENDING" : "HELD";
            var changed = await ExecuteAsync(tx, """
                UPDATE dc.artifact_scan_job SET state=@state, outcome_code=@code,
                    due_at=clock_timestamp()+interval '1 minute', lease_token=NULL, lease_until=NULL
                WHERE tenant_id=@tenant AND facility_id=@facility AND raw_id=@raw AND state='LEASED'
                    AND lease_token=@fence AND lease_until>clock_timestamp()
                """, cancellationToken, Scoped(lease.Site, ("raw", lease.RawId), ("fence", lease.Fence), ("state", state), ("code", ScanCode(result))));
            if (changed == 1)
            {
                await AuditAsync(tx, lease.Site, worker, lease.RawId, ScanCode(result), cancellationToken);
            }

            return changed == 1;
        }, cancellationToken);

    internal Task<bool> ExpireNextAsync(ArtifactSite site, CancellationToken cancellationToken) =>
        SiteAsync(db, site, async tx =>
        {
            UploadRow? expired = null;
            await using var pick = Command(tx, """
                SELECT upload_id,envelope::text,object_epoch,state,expires_at,true,reserved_charge,cleaned_at,
                    completion_token,false,manifest_sha256,gateway_id
                FROM dc.artifact_upload WHERE tenant_id=@tenant AND facility_id=@facility AND state IN ('OPEN','FINALIZING')
                    AND expires_at<=clock_timestamp()
                ORDER BY expires_at,upload_id FOR UPDATE SKIP LOCKED LIMIT 1
                """, Scoped(site));
            await using (var row = await pick.ExecuteReaderAsync(cancellationToken))
            {
                if (await row.ReadAsync(cancellationToken))
                {
                    expired = DecodeUpload(row, new GatewayScope(site.TenantId, site.FacilityId, row.GetGuid(11)));
                }
            }

            if (expired is null)
            {
                return false;
            }

            await CloseUploadAsync(tx, expired, "EXPIRED", cancellationToken);
            return true;
        }, cancellationToken);

    internal Task<CleanupLease?> ClaimCleanupAsync(ArtifactSite site, CancellationToken cancellationToken) =>
        SiteAsync<CleanupLease?>(db, site, async tx =>
        {
            await using var pick = Command(tx, """
                SELECT u.upload_id,u.envelope::text,c.object_epoch,u.state,u.expires_at,false,u.reserved_charge,
                    u.cleaned_at,u.completion_token,false,u.manifest_sha256,u.gateway_id
                FROM dc.artifact_cleanup c JOIN dc.artifact_upload u USING (tenant_id,facility_id,upload_id)
                WHERE c.tenant_id=@tenant AND c.facility_id=@facility
                    AND c.due_at<=clock_timestamp() AND (c.lease_until IS NULL OR c.lease_until<=clock_timestamp())
                    AND (u.object_epoch<>c.object_epoch OR u.state IN ('COMMITTED','ABORTED','EXPIRED'))
                ORDER BY c.due_at,c.upload_id FOR UPDATE OF c SKIP LOCKED LIMIT 1
                """, Scoped(site));
            UploadRow upload;
            await using (var row = await pick.ExecuteReaderAsync(cancellationToken))
            {
                if (!await row.ReadAsync(cancellationToken))
                {
                    return null;
                }

                upload = DecodeUpload(row, new GatewayScope(site.TenantId, site.FacilityId, row.GetGuid(11)));
            }

            var fence = Guid.NewGuid();
            await ExecuteAsync(tx, """
                UPDATE dc.artifact_cleanup SET lease_token=@fence, lease_until=clock_timestamp()+interval '3 minutes'
                WHERE tenant_id=@tenant AND facility_id=@facility AND upload_id=@upload AND object_epoch=@epoch
                """, cancellationToken, ForUpload(upload, ("fence", fence)));

            await using var retainedReference = Command(tx, """
                SELECT EXISTS (SELECT 1 FROM dc.artifact_raw
                    WHERE tenant_id=@tenant AND facility_id=@facility AND object_key=@key)
                """, ForUpload(upload, ("key", ArtifactObjectKeys.Final(upload))));
            var referenced = await retainedReference.ExecuteScalarAsync(cancellationToken) is true;
            return new CleanupLease(upload, fence, await ReadPartsAsync(tx, upload, cancellationToken), !referenced);
        }, cancellationToken);

    internal Task<bool> FinishCleanupAsync(CleanupLease lease, bool retainOrphanCharge, CancellationToken cancellationToken) =>
        SiteAsync(db, lease.Upload.Scope.Site, async tx =>
        {
            var stage = lease.Upload;
            // Intake closes in lane -> upload -> quota order. Cleanup takes upload before its own queue row.
            await using var inspect = Command(tx, """
                SELECT reserved_charge FROM dc.artifact_upload
                WHERE tenant_id=@tenant AND facility_id=@facility AND upload_id=@upload AND object_epoch=@epoch
                    AND state IN ('COMMITTED','ABORTED','EXPIRED') AND cleaned_at IS NULL
                FOR UPDATE
                """, ForUpload(stage));
            var charge = await inspect.ExecuteScalarAsync(cancellationToken) as long?;
            var changed = await ExecuteAsync(tx, """
                UPDATE dc.artifact_cleanup SET cleaned_at=COALESCE(cleaned_at,clock_timestamp()),
                    due_at=clock_timestamp()+interval '1 day',lease_token=NULL,lease_until=NULL
                WHERE tenant_id=@tenant AND facility_id=@facility AND upload_id=@upload AND object_epoch=@epoch
                    AND lease_token=@fence AND lease_until>clock_timestamp()
                """, cancellationToken, ForUpload(stage, ("fence", lease.Fence)));
            if (changed != 1)
            {
                return false;
            }

            if (!retainOrphanCharge && charge is { } amount)
            {
                await ExecuteAsync(tx, """
                    UPDATE dc.artifact_upload SET reserved_charge=0,cleaned_at=clock_timestamp()
                    WHERE tenant_id=@tenant AND facility_id=@facility AND upload_id=@upload AND object_epoch=@epoch AND cleaned_at IS NULL;
                    UPDATE dc.artifact_quota SET reserved_bytes=reserved_bytes-@charge WHERE tenant_id=@tenant
                    """, cancellationToken, ForUpload(stage, ("charge", amount)));
            }

            return true;
        }, cancellationToken);

    internal Task<ScanLease?> ReadForReconciliationAsync(ArtifactSite site, Guid raw, CancellationToken cancellationToken) =>
        SiteAsync<ScanLease?>(db, site, async tx =>
        {
            await using var query = Command(tx, """
                SELECT a.object_key,a.object_version,u.byte_length,u.artifact_sha256,u.media_type
                FROM dc.artifact_raw a
                JOIN dc.artifact_upload u USING (tenant_id,facility_id,raw_id,upload_id)
                JOIN dc.artifact_receipt r USING (tenant_id,facility_id,raw_id)
                JOIN dc.artifact_scan_job j USING (tenant_id,facility_id,raw_id)
                WHERE a.tenant_id=@tenant AND a.facility_id=@facility AND a.raw_id=@raw
                """, Scoped(site, ("raw", raw)));
            await using var row = await query.ExecuteReaderAsync(cancellationToken);
            return await row.ReadAsync(cancellationToken)
                ? new ScanLease(site, raw, Guid.Empty, 0, new ArtifactObjectVersion(row.GetString(0), row.GetString(1), row.GetInt64(2)),
                    row.GetString(3), row.GetString(4))
                : null;
        }, cancellationToken);

    internal Task RecordReconciliationAsync(ArtifactSite site, Guid raw, Guid worker, string code, CancellationToken cancellationToken) =>
        SiteAsync(db, site, async tx =>
        {
            if (code != "ARTIFACT_RECONCILED")
            {
                await ExecuteAsync(tx, """
                    UPDATE dc.artifact_scan_job SET state='HELD',outcome_code=@code,lease_token=NULL,lease_until=NULL
                    WHERE tenant_id=@tenant AND facility_id=@facility AND raw_id=@raw AND state <> 'HELD'
                    """, cancellationToken, Scoped(site, ("raw", raw), ("code", code)));
            }

            return await AuditAsync(tx, site, worker, raw, code, cancellationToken);
        }, cancellationToken);

    private static string ScanCode(ArtifactScanDecision scan) => scan switch
    {
        ArtifactScanDecision.Clean => "SCAN_CLEAN",
        ArtifactScanDecision.Blocked => "SCAN_UNSAFE_CONTENT",
        ArtifactScanDecision.MissingObject => "ARTIFACT_OBJECT_MISSING",
        ArtifactScanDecision.IntegrityFailure => "ARTIFACT_INTEGRITY_MISMATCH",
        _ => "SCAN_UNAVAILABLE",
    };
}
