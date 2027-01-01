using System.Text;
using System.Text.Json;
using Amazon.Runtime;
using DeviceConnect.Contracts;
using Microsoft.AspNetCore.Http;
using static DeviceConnect.Artifacts.ArtifactDb;

namespace DeviceConnect.Artifacts;

public sealed partial class ArtifactAttachmentService
{
    private const int PreviewLimit = 32 * 1024;

    public async Task<IResult> OpenCaptureOperatorPreviewAsync(ArtifactSite site, Guid actorId, Guid commandId,
        CancellationToken cancellationToken)
    {
        var candidate = await SiteAsync<PreviewCandidate?>(db, site, async tx =>
        {
            await using var query = Command(tx, """
                SELECT r.representation,r.representation_sha256,raw.raw_id,issuance.issuance_id,
                    command.context_id,command.context_version,command.session_id,o.attempt_id,o.evidence_sha256,
                    link.artifact_raw_id,link.artifact_sha256,link.artifact_manifest_sha256,link.object_version,
                    artifact.object_key,artifact.object_version,upload.byte_length,upload.media_type
                FROM dc.capture_command command
                JOIN dc.capture_command_event issued USING (tenant_id,facility_id,command_id)
                JOIN dc.capture_evidence evidence USING (tenant_id,facility_id,command_id)
                JOIN dc.captured_raw raw ON (raw.tenant_id,raw.facility_id,raw.raw_id)=
                    (evidence.tenant_id,evidence.facility_id,evidence.raw_id)
                JOIN dc.context_issuance issuance ON (issuance.tenant_id,issuance.facility_id,issuance.context_id)=
                    (command.tenant_id,command.facility_id,command.context_id)
                JOIN dc.capture_parse_job job ON (job.tenant_id,job.facility_id,job.raw_id)=
                    (raw.tenant_id,raw.facility_id,raw.raw_id)
                JOIN dc.capture_result_revision r ON (r.tenant_id,r.facility_id,r.raw_id)=
                    (raw.tenant_id,raw.facility_id,raw.raw_id)
                JOIN dc.capture_technical_outcome o ON (o.tenant_id,o.facility_id,o.raw_id,o.evaluation_id)=
                    (r.tenant_id,r.facility_id,r.raw_id,r.evaluation_id)
                JOIN dc.capture_parse_candidate candidate ON (candidate.tenant_id,candidate.facility_id,
                    candidate.raw_id,candidate.attempt_id)=(o.tenant_id,o.facility_id,o.raw_id,o.attempt_id)
                JOIN dc.capture_result_event published ON (published.tenant_id,published.facility_id,
                    published.destination_id,published.result_id,published.revision)=
                    (r.tenant_id,r.facility_id,r.destination_id,r.result_id,r.revision)
                JOIN dc.destination destination ON (destination.tenant_id,destination.facility_id,destination.destination_id)=
                    (r.tenant_id,r.facility_id,r.destination_id)
                JOIN dc.capture_artifact_link link ON (link.tenant_id,link.facility_id,link.capture_raw_id)=
                    (raw.tenant_id,raw.facility_id,raw.raw_id)
                JOIN dc.artifact_access_grant access ON (access.tenant_id,access.facility_id,access.raw_id)=
                    (link.tenant_id,link.facility_id,link.artifact_raw_id)
                JOIN dc.artifact_raw artifact ON (artifact.tenant_id,artifact.facility_id,artifact.raw_id)=
                    (link.tenant_id,link.facility_id,link.artifact_raw_id)
                JOIN dc.artifact_upload upload ON (upload.tenant_id,upload.facility_id,upload.upload_id,upload.raw_id)=
                    (artifact.tenant_id,artifact.facility_id,artifact.upload_id,artifact.raw_id)
                JOIN dc.artifact_receipt artifact_receipt ON (artifact_receipt.tenant_id,artifact_receipt.facility_id,
                    artifact_receipt.raw_id,artifact_receipt.receipt_id)=
                    (link.tenant_id,link.facility_id,link.artifact_raw_id,link.artifact_receipt_id)
                JOIN dc.artifact_scan_job scan ON (scan.tenant_id,scan.facility_id,scan.raw_id)=
                    (link.tenant_id,link.facility_id,link.artifact_raw_id)
                WHERE command.tenant_id=@tenant AND command.facility_id=@facility AND command.command_id=@command
                    AND command.state='COMPLETED' AND issued.event_id=command.command_id AND issued.version=1
                    AND issued.state='REQUESTED' AND issued.reason_code='OPERATOR_REQUEST' AND issued.actor_id=@actor
                    AND (raw.command_id,raw.session_id,raw.context_id,raw.context_version)=
                        (command.command_id,command.session_id,command.context_id,command.context_version)
                    AND raw.envelope->>'issuanceId'=issuance.issuance_id::text
                    AND raw.envelope->>'correlationSha256'=evidence.correlation_sha256
                    AND issuance.correlation_sha256=evidence.correlation_sha256 AND issuance.current_state='ACTIVE'
                    AND issuance.current_version=command.context_version AND job.state='DONE'
                    AND job.outcome_code='AWAITING_POLICY' AND job.candidate_attempt_id=o.attempt_id
                    AND o.disposition='ELIGIBLE' AND o.destination_id=r.destination_id AND o.observed_context_active
                    AND (o.observed_context_id,o.observed_issuance_id,o.observed_context_version,o.observed_context_issuer)=
                        (command.context_id,issuance.issuance_id,command.context_version,issuance.issuer)
                    AND o.evidence_sha256=raw.envelope->>'payloadSha256' AND r.revision=1 AND destination.enabled
                    AND (candidate.command_id,candidate.session_id,candidate.context_id,candidate.issuance_id,
                        candidate.context_version)=(command.command_id,command.session_id,command.context_id,
                        issuance.issuance_id,command.context_version)
                    AND candidate.mode='ON_DEMAND' AND candidate.source_status='FINAL'
                    AND candidate.receipt_id=raw.receipt_id AND candidate.output_sha256=o.candidate_sha256
                    AND candidate.payload_sha256=o.evidence_sha256 AND candidate.gateway_received_at_utc=evidence.captured_at_utc
                    AND access.actor_id=@actor AND access.revoked_at IS NULL AND access.expires_at>clock_timestamp()
                    AND link.command_id=command.command_id AND link.device_session_id=command.session_id
                    AND link.issuance_id=issuance.issuance_id AND link.context_id=command.context_id
                    AND link.context_version=command.context_version AND link.parse_attempt_id=o.attempt_id
                    AND (link.gateway_id,link.assignment_id,link.generation,link.device_id,link.profile_lock)=
                        (command.gateway_id,command.assignment_id,command.generation,command.device_id,command.profile_lock)
                    AND link.upload_id=artifact.upload_id
                    AND artifact.object_version=link.object_version AND upload.artifact_sha256=link.artifact_sha256
                    AND artifact.manifest_sha256=link.artifact_manifest_sha256 AND upload.state='COMMITTED'
                    AND upload.media_type='text/plain' AND upload.byte_length BETWEEN 1 AND @max_bytes AND scan.state='CLEAN'
                LIMIT 2
                """, Scoped(site, ("actor", actorId), ("command", commandId), ("max_bytes", PreviewLimit)));
            PreviewCandidate? selected = null;
            await using (var rows = await query.ExecuteReaderAsync(cancellationToken))
            {
                if (await rows.ReadAsync(cancellationToken))
                {
                    selected = new(rows.GetFieldValue<byte[]>(0), rows.GetString(1), rows.GetGuid(2), rows.GetGuid(3),
                        rows.GetGuid(4), rows.GetInt32(5), rows.GetGuid(6), rows.GetGuid(7), rows.GetString(8),
                        rows.GetGuid(9), rows.GetString(10), rows.GetString(11), rows.GetString(12), rows.GetString(13),
                        rows.GetString(14), rows.GetInt64(15), rows.GetString(16));
                    if (await rows.ReadAsync(cancellationToken)) return null;
                }
            }
            if (selected is null || WireJson.Sha256(selected.Representation) != selected.RepresentationSha256)
                return null;
            await AuditAsync(tx, site, actorId, selected.ArtifactRawId, "CAPTURE_ARTIFACT_PREVIEW_AUTHORIZED", cancellationToken);
            return selected;
        }, cancellationToken);
        if (candidate is null) return Results.NotFound();

        CanonicalCaptureV2? capture;
        try { capture = JsonSerializer.Deserialize<CanonicalCaptureV2>(candidate.Representation, WireJson.Options); }
        catch (JsonException) { return Results.NotFound(); }
        if (capture is not { SchemaVersion: "2.0", RecordType: "SYNTHETIC_CAPTURE", Context: not null,
                Panel: { Observations: { Length: > 0 and <= 100 } }, Source: not null,
                Decision: { Disposition: "TECHNICALLY_ELIGIBLE" } } || capture.Source.CommandId != commandId ||
            capture.Source.RawId != candidate.CaptureRawId || capture.Source.ParseAttemptId != candidate.ParseAttemptId ||
            capture.Source.DeviceSessionId != candidate.SessionId || capture.Context.ContextId != candidate.ContextId ||
            capture.Context.IssuanceId != candidate.IssuanceId || capture.Context.Revision != candidate.ContextVersion ||
            capture.Source.PayloadSha256 != candidate.PayloadSha256)
            return Results.NotFound();

        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(TimeSpan.FromMinutes(2));
            var version = new ArtifactObjectVersion(candidate.ObjectKey, candidate.ArtifactObjectVersion, candidate.ByteLength);
            using var opened = await readOnlyObjects.OpenAsync(version, deadline.Token);
            var bytes = new byte[checked((int)candidate.ByteLength)];
            await opened.Contents.ReadExactlyAsync(bytes, deadline.Token);
            if (await opened.Contents.ReadAsync(new byte[1], deadline.Token) != 0 ||
                WireJson.Sha256(bytes) != candidate.ArtifactSha256)
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            string text;
            try { text = new UTF8Encoding(false, true).GetString(bytes); }
            catch (DecoderFallbackException) { return Results.NotFound(); }
            return new CaptureArtifactPreviewResult(commandId, candidate.ArtifactRawId, candidate.ArtifactSha256, text);
        }
        catch (Exception error) when (error is IOException or AmazonClientException or AmazonServiceException or HttpRequestException ||
            (error is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }

    private sealed record PreviewCandidate(byte[] Representation, string RepresentationSha256, Guid CaptureRawId,
        Guid IssuanceId, Guid ContextId, int ContextVersion, Guid SessionId, Guid ParseAttemptId, string PayloadSha256,
        Guid ArtifactRawId, string ArtifactSha256, string ArtifactManifestSha256, string ObjectVersion,
        string ObjectKey, string ArtifactObjectVersion, long ByteLength, string MediaType);

    private sealed class CaptureArtifactPreviewResult(Guid commandId, Guid artifactRawId, string sha256, string text) : IResult
    {
        public Task ExecuteAsync(HttpContext http)
        {
            http.Response.Headers.CacheControl = "no-store";
            http.Response.Headers["X-Content-Type-Options"] = "nosniff";
            http.Response.Headers.ContentSecurityPolicy = "default-src 'none'; sandbox; frame-ancestors 'none'";
            return Results.Json(new
            {
                schemaVersion = "2.0", commandId, artifactRawId, sha256, mediaType = "text/plain", text
            }, WireJson.Options).ExecuteAsync(http);
        }
    }
}
