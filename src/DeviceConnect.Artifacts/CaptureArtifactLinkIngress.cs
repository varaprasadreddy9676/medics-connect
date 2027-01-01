using DeviceConnect.Contracts;
using DeviceConnect.Infrastructure.Postgres;
using Npgsql;

namespace DeviceConnect.Artifacts;

public sealed class CaptureArtifactLinkIngress(NpgsqlDataSource db)
{
    public Task<ArtifactOutcome<CaptureArtifactLinkReplyV2>> LinkAsync(string fingerprint,
        CaptureArtifactLinkAssertionV2 assertion, CancellationToken cancellationToken) =>
        ArtifactDb.GatewayAsync(db, fingerprint, async (tx, scope) =>
        {
            if (assertion.GatewayId != scope.GatewayId.ToString("D"))
                return new ArtifactOutcome<CaptureArtifactLinkReplyV2>(403, "CAPTURE_LINK_REFUSED");

            await using var command = ArtifactDb.Command(tx, """
                SELECT outcome, capture_raw_id, artifact_raw_id, linked_at
                FROM dc.link_capture_artifact(
                    @cert_fingerprint, @asserted_capture_raw::uuid, @asserted_command::uuid,
                    @asserted_session::uuid, @asserted_issuance::uuid, @asserted_context::uuid,
                    @asserted_context_version, @asserted_gateway::uuid,
                    @asserted_assignment::uuid, @asserted_generation::bigint, @asserted_device::uuid,
                    @asserted_profile, @asserted_artifact_raw::uuid, @asserted_upload::uuid,
                    @asserted_receipt::uuid, @asserted_artifact_sha256, @asserted_manifest_sha256)
                """,
                ("cert_fingerprint", fingerprint), ("asserted_capture_raw", assertion.CaptureRawId),
                ("asserted_command", assertion.CommandId), ("asserted_session", assertion.DeviceSessionId),
                ("asserted_issuance", assertion.IssuanceId), ("asserted_context", assertion.ContextId),
                ("asserted_context_version", assertion.ContextVersion),
                ("asserted_gateway", assertion.GatewayId), ("asserted_assignment", assertion.AssignmentId),
                ("asserted_generation", assertion.Generation), ("asserted_device", assertion.DeviceId),
                ("asserted_profile", assertion.ProfileLockSha256), ("asserted_artifact_raw", assertion.ArtifactRawId),
                ("asserted_upload", assertion.UploadId), ("asserted_receipt", assertion.ArtifactReceiptId),
                ("asserted_artifact_sha256", assertion.ArtifactSha256),
                ("asserted_manifest_sha256", assertion.ArtifactManifestSha256));

            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
                return new ArtifactOutcome<CaptureArtifactLinkReplyV2>(503, "CAPTURE_LINK_UNAVAILABLE");
            var outcome = reader.GetString(0);
            var captureId = reader.IsDBNull(1) ? assertion.CaptureRawId : reader.GetGuid(1).ToString("D");
            var artifactId = reader.IsDBNull(2) ? assertion.ArtifactRawId : reader.GetGuid(2).ToString("D");
            var linkedAt = reader.IsDBNull(3) ? string.Empty : WireJson.Utc(reader.GetFieldValue<DateTimeOffset>(3));
            var status = outcome switch { "LINKED" => 201, "REPLAY" => 200, "CONFLICT" => 409, "REFUSED" => 403, _ => 503 };
            var reason = status is 201 or 200 ? null : outcome switch
            {
                "CONFLICT" => "CAPTURE_LINK_CONFLICT",
                "REFUSED" => "CAPTURE_LINK_REFUSED",
                _ => "CAPTURE_LINK_UNAVAILABLE",
            };
            var reply = new CaptureArtifactLinkReplyV2("2.0", outcome, reason, captureId, artifactId, linkedAt);
            return new ArtifactOutcome<CaptureArtifactLinkReplyV2>(status, reason ?? string.Empty,
                status < 300 ? reply : null);
        }, cancellationToken);
}
