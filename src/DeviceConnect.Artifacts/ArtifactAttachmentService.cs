using Amazon.Runtime;
using Microsoft.AspNetCore.Http;
using Npgsql;
using static DeviceConnect.Artifacts.ArtifactDb;

namespace DeviceConnect.Artifacts;

public sealed partial class ArtifactAttachmentService(NpgsqlDataSource db, IArtifactObjectStore readOnlyObjects)
{
    // The caller first authorizes the signed JWT for artifact:read, then passes its trusted actor and site.
    public async Task<IResult> OpenAuthorizedActorAsync(ArtifactSite site, Guid actorId, Guid rawId, CancellationToken cancellationToken)
    {
        var version = await SiteAsync<ArtifactObjectVersion?>(db, site, async tx =>
        {
            await using var query = Command(tx, """
                SELECT a.object_key,a.object_version,u.byte_length
                FROM dc.artifact_access_grant g
                JOIN dc.artifact_raw a USING (tenant_id,facility_id,raw_id)
                JOIN dc.artifact_upload u USING (tenant_id,facility_id,raw_id,upload_id)
                JOIN dc.artifact_scan_job j USING (tenant_id,facility_id,raw_id)
                WHERE g.tenant_id=@tenant AND g.facility_id=@facility AND g.actor_id=@actor
                    AND g.raw_id=@raw AND g.revoked_at IS NULL AND g.expires_at>clock_timestamp() AND j.state='CLEAN'
                """, Scoped(site, ("actor", actorId), ("raw", rawId)));
            ArtifactObjectVersion? selected = null;
            await using (var row = await query.ExecuteReaderAsync(cancellationToken))
            {
                if (await row.ReadAsync(cancellationToken))
                {
                    selected = new ArtifactObjectVersion(row.GetString(0), row.GetString(1), row.GetInt64(2));
                }
            }

            if (selected is not null)
            {
                await AuditAsync(tx, site, actorId, rawId, "ARTIFACT_ATTACHMENT_AUTHORIZED", cancellationToken);
            }

            return selected;
        }, cancellationToken);

        return version is null ? Results.NotFound() : new AttachmentResult(rawId, version, readOnlyObjects);
    }

    private sealed class AttachmentResult(Guid id, ArtifactObjectVersion version, IArtifactObjectStore objects) : IResult
    {
        public async Task ExecuteAsync(HttpContext context)
        {
            context.Response.Headers.CacheControl = "no-store";
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            deadline.CancelAfter(TimeSpan.FromMinutes(2));
            try
            {
                using var content = await objects.OpenAsync(version, deadline.Token);
                context.Response.ContentType = "application/octet-stream";
                context.Response.ContentLength = version.ByteLength;
                context.Response.Headers.ContentDisposition = $"attachment; filename=\"{id:D}.bin\"";
                context.Response.Headers["X-Content-Type-Options"] = "nosniff";
                context.Response.Headers["Content-Security-Policy"] = "sandbox; default-src 'none'";
                await content.Contents.CopyToAsync(context.Response.Body, deadline.Token);
            }
            catch (Exception error) when (error is AmazonClientException or AmazonServiceException or IOException or HttpRequestException ||
                (error is OperationCanceledException && !context.RequestAborted.IsCancellationRequested))
            {
                if (context.Response.HasStarted)
                {
                    context.Abort();
                    return;
                }

                context.Response.Clear();
                context.Response.Headers.CacheControl = "no-store";
                context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            }
        }
    }
}
