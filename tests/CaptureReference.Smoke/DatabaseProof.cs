using System.Diagnostics;
using System.Text.Json;
using DeviceConnect.Contracts;

internal static class DatabaseProof
{
    public static async Task VerifyAsync(Site site, SignedCaptureV2 command, CaptureEvidenceEnvelopeV2 envelope,
        CaptureEvidenceReceiptV2 receipt, ReferenceCaptureFrameV2 frame, byte[] payload, CancellationToken ct)
    {
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
        wait.CancelAfter(TimeSpan.FromSeconds(55));
        var raw = Guid.Parse(envelope.RawId);
        // The values interpolated here have been parsed as GUIDs. The observer only reads the disposable Postgres stack.
        var query = $"""
            BEGIN READ ONLY;
            SET LOCAL statement_timeout = '3s';
            SET LOCAL dc.tenant_id = '{site.TenantId:D}';
            SET LOCAL dc.facility_id = '{site.FacilityId:D}';
            SELECT json_build_object(
                'state', j.state, 'code', j.outcome_code, 'byteHex', encode(r.payload, 'hex'),
                'receiptId', r.receipt_id, 'parseReceipt', c.receipt_id,
                'mode', c.mode, 'commandId', c.command_id, 'sessionId', c.session_id,
                'contextId', c.context_id, 'issuanceId', c.issuance_id,
                'contextVersion', c.context_version, 'contextIssuer', c.context_issuer,
                'correlation', c.correlation_sha256, 'digest', c.payload_sha256,
                'right', c.right_lexeme, 'left', c.left_lexeme, 'source', c.source_message_id,
                'attemptStatus', a.status, 'manifest', a.parser_manifest_sha256, 'package', a.parser_package_sha256,
                'profile', a.profile_lock, 'attempts', j.attempt_count,
                'commandState', (SELECT state FROM dc.capture_command WHERE command_id='{command.CommandId:D}'),
                'rawCount', (SELECT count(*) FROM dc.captured_raw WHERE command_id='{command.CommandId:D}'),
                'evidenceCount', (SELECT count(*) FROM dc.capture_evidence WHERE command_id='{command.CommandId:D}'),
                'states', (SELECT array_agg(state ORDER BY version) FROM dc.capture_command_event WHERE command_id='{command.CommandId:D}')
            )::text
            FROM dc.captured_raw r
            JOIN dc.capture_parse_job j USING(tenant_id, facility_id, raw_id)
            LEFT JOIN dc.capture_parse_candidate c ON (c.tenant_id, c.facility_id, c.raw_id, c.attempt_id) =
                (j.tenant_id, j.facility_id, j.raw_id, j.candidate_attempt_id)
            LEFT JOIN dc.capture_parse_attempt a ON (a.tenant_id, a.facility_id, a.raw_id, a.attempt_id) =
                (c.tenant_id, c.facility_id, c.raw_id, c.attempt_id)
            WHERE r.tenant_id = '{site.TenantId:D}' AND r.facility_id = '{site.FacilityId:D}' AND r.raw_id = '{raw:D}';
            ROLLBACK;
            """;
        using var approvalFile = JsonDocument.Parse(await File.ReadAllBytesAsync(".dev/capture/fixture.json", wait.Token));
        var approval = approvalFile.RootElement.GetProperty("approval");
        while (true)
        {
            var output = await QueryAsync(query, wait.Token);
            if (!string.IsNullOrWhiteSpace(output))
            {
                using var report = JsonDocument.Parse(output);
                var row = report.RootElement;
                var state = Text(row, "state");
                if (state is "DONE" or "HELD")
                {
                    if (state == "DONE" && Text(row, "code") == "AWAITING_POLICY" &&
                        Text(row, "attemptStatus") == "PARSED" && Text(row, "mode") == "ON_DEMAND" &&
                        Text(row, "byteHex") == Convert.ToHexStringLower(payload) &&
                        Text(row, "receiptId") == receipt.ReceiptId && Text(row, "parseReceipt") == receipt.ReceiptId &&
                        Text(row, "profile") == command.ProfileLockSha256 &&
                        Text(row, "manifest") == Text(approval, "manifestSha256") && Text(row, "package") == Text(approval, "packageSha256") &&
                        Text(row, "commandId") == command.CommandId.ToString("D") && Text(row, "sessionId") == envelope.DeviceSessionId &&
                        Text(row, "contextId") == envelope.ContextId && Text(row, "issuanceId") == envelope.IssuanceId &&
                        row.GetProperty("contextVersion").GetInt32() == envelope.ContextVersion &&
                        Text(row, "contextIssuer") == "urn:dc:demo:order" && Text(row, "correlation") == envelope.CorrelationSha256 &&
                        Text(row, "digest") == envelope.PayloadSha256 && Text(row, "source") == frame.SourceMessageId &&
                        Text(row, "right") == frame.RightLexeme && Text(row, "left") == frame.LeftLexeme &&
                        Text(row, "commandState") == "COMPLETED" && row.GetProperty("rawCount").GetInt32() == 1 &&
                        row.GetProperty("evidenceCount").GetInt32() == 1 &&
                        row.GetProperty("states").EnumerateArray().Select(element => element.GetString())
                            .SequenceEqual(["REQUESTED", "ACCEPTED", "ARMED", "EXECUTING", "COMPLETED"]))
                        return;
                    throw new InvalidDataException($"Stored capture evidence or parser identity differs from the expected result ({state}/{Text(row, "code")}).");
                }
            }
            await Task.Delay(500, wait.Token);
        }
    }

    private static string? Text(JsonElement value, string key) => value.GetProperty(key).GetString();

    internal static async Task GrantLinkedArtifactViewerAsync(Site site, Guid commandId, Guid artifactRawId,
        CancellationToken ct)
    {
        var output = await QueryAsync($"""
            BEGIN;
            SET LOCAL statement_timeout = '3s';
            SET LOCAL dc.tenant_id = '{site.TenantId:D}';
            SET LOCAL dc.facility_id = '{site.FacilityId:D}';
            INSERT INTO dc.artifact_access_grant (tenant_id,facility_id,actor_id,raw_id,expires_at)
            SELECT c.tenant_id,c.facility_id,e.actor_id,a.raw_id,clock_timestamp() + interval '10 minutes'
            FROM dc.capture_command c
            JOIN dc.capture_command_event e USING (tenant_id,facility_id,command_id)
            JOIN dc.artifact_upload a USING (tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,profile_lock)
            WHERE c.tenant_id='{site.TenantId:D}' AND c.facility_id='{site.FacilityId:D}' AND c.command_id='{commandId:D}'
                AND c.state='COMPLETED' AND e.version=1 AND e.state='REQUESTED' AND e.reason_code='OPERATOR_REQUEST'
                AND a.raw_id='{artifactRawId:D}' AND a.state='COMMITTED'
            RETURNING raw_id;
            COMMIT;
            """, ct);
        if (!Guid.TryParse(output.Trim(), out var granted) || granted != artifactRawId)
            throw new InvalidDataException("The exact synthetic artifact viewer grant was not created.");
    }

    internal static async Task SeedManualPolicyAsync(Site site, SignedCaptureV2 command, CancellationToken ct)
    {
        if (!WireJson.IsDigest(command.ProfileLockSha256))
            throw new InvalidDataException("The synthetic manual policy requires the exact verified profile.");
        // The only SQL inputs are validated IDs and the verified lowercase SHA-256.
        var inserted = await QueryAsync($"""
            BEGIN;
            SET LOCAL statement_timeout = '3s';
            SET LOCAL dc.tenant_id = '{site.TenantId:D}';
            SET LOCAL dc.facility_id = '{site.FacilityId:D}';
            INSERT INTO dc.capture_technical_policy (tenant_id,facility_id,policy_id,version,device_id,profile_lock,
                mapping_version,context_issuer,destination_id,mode,effective_from,expires_at,approved_by)
            SELECT tenant_id,facility_id,gen_random_uuid(),1,'{site.DeviceId:D}','{command.ProfileLockSha256}',
                '2.0.0','urn:dc:demo:order',destination_id,'MANUAL',clock_timestamp()-interval '1 second',
                clock_timestamp()+interval '10 minutes',gen_random_uuid()
            FROM dc.destination WHERE tenant_id='{site.TenantId:D}' AND facility_id='{site.FacilityId:D}' AND enabled
            RETURNING policy_id;
            COMMIT;
            """, ct);
        if (!Guid.TryParse(inserted.Trim(), out _))
            throw new InvalidDataException("A single approved destination is required by the synthetic technical policy.");
    }

    internal static async Task<ApprovedResult> ReadApprovedResultAsync(Site site, SignedCaptureV2 command,
        CaptureEvidenceEnvelopeV2 envelope, CaptureEvidenceReceiptV2 receipt, ReferenceCaptureFrameV2 frame,
        Guid evaluation, CancellationToken ct)
    {
        var raw = Guid.Parse(envelope.RawId);
        var output = await QueryAsync($"""
            BEGIN READ ONLY;
            SET LOCAL statement_timeout = '3s';
            SET LOCAL dc.tenant_id = '{site.TenantId:D}';
            SET LOCAL dc.facility_id = '{site.FacilityId:D}';
            SELECT json_build_object('digest', r.representation_sha256, 'hex', encode(r.representation,'hex'),
                'tenantId', r.tenant_id, 'facilityId', r.facility_id, 'destinationId', e.destination_id,
                'eventId', e.event_id, 'resultId', r.result_id, 'revision', r.revision)::text
            FROM dc.capture_result_revision r JOIN dc.capture_result_event e
                USING (tenant_id,facility_id,destination_id,result_id,revision)
            WHERE r.tenant_id='{site.TenantId:D}' AND r.facility_id='{site.FacilityId:D}' AND r.raw_id='{raw:D}';
            ROLLBACK;
            """, ct);
        using var record = JsonDocument.Parse(output);
        var row = record.RootElement;
        var bytes = Convert.FromHexString(row.GetProperty("hex").GetString()!);
        var digest = WireJson.Sha256(bytes);
        var canonical = JsonSerializer.Deserialize<CanonicalCaptureV2>(bytes, WireJson.Options) ??
            throw new InvalidDataException("The published revision has no canonical representation.");
        var tenant = row.GetProperty("tenantId").GetGuid();
        var facility = row.GetProperty("facilityId").GetGuid();
        var destination = row.GetProperty("destinationId").GetGuid();
        var eventId = row.GetProperty("eventId").GetGuid();
        if (tenant != site.TenantId || facility != site.FacilityId || destination == Guid.Empty || eventId == Guid.Empty ||
            digest != Text(row, "digest") || canonical.ResultId != row.GetProperty("resultId").GetGuid() ||
            canonical.Revision != 1 || row.GetProperty("revision").GetInt32() != canonical.Revision ||
            canonical.Source.RawId != raw || canonical.Source.ReceiptId != Guid.Parse(receipt.ReceiptId) ||
            canonical.Source.CommandId != command.CommandId || canonical.Source.DeviceSessionId != command.DeviceSessionId ||
            canonical.Context.IssuanceId != command.IssuanceId || canonical.Decision.EvaluationId != evaluation ||
            canonical.Decision.Disposition != "TECHNICALLY_ELIGIBLE" ||
            !canonical.Panel.Observations.SequenceEqual(new[]
            {
                CanonicalCaptureObservationV2.ReferenceDecimal(1, "R", "RIGHT", frame.RightLexeme),
                CanonicalCaptureObservationV2.ReferenceDecimal(2, "L", "LEFT", frame.LeftLexeme)
            }))
            throw new InvalidDataException("The published revision does not bind the exact approved source evidence.");

        var projection = JsonSerializer.SerializeToElement(new
        {
            schemaVersion = "2.0", commandId = command.CommandId, canonical.ResultId, canonical.Revision,
            representationSha256 = digest,
            observations = canonical.Panel.Observations.Select(o => new
            {
                o.Position, o.SourceField, o.Laterality, o.ValueOriginal, o.UnitProfileDeclared
            }),
            sourceObservedAtUtc = canonical.Source.DeviceAssertedCapture.ValueUtc,
        }, WireJson.Options);
        var publication = new PublicationManifest("2.0", tenant, facility, destination, eventId, canonical.ResultId,
            canonical.Revision, digest, canonical.Source.CommandId!.Value, canonical.Source.RawId);
        return new(projection, publication);
    }

    internal sealed record ApprovedResult(JsonElement Projection, PublicationManifest Publication);

    internal sealed record PublicationManifest(string SchemaVersion, Guid TenantId, Guid FacilityId, Guid DestinationId,
        Guid EventId, Guid ResultId, int Revision, string RepresentationSha256, Guid CommandId, Guid RawId);

    private static async Task<string> QueryAsync(string sql, CancellationToken ct)
    {
        var start = new ProcessStartInfo("./ops/compose.sh")
        {
            UseShellExecute = false, RedirectStandardOutput = true,
            ArgumentList = { "-f", "compose.yaml", "-f", "ops/compose.capture.yaml", "-f", "ops/compose.capture-parser.yaml",
                "exec", "-T", "postgres", "psql", "--no-psqlrc", "-qAt", "-v", "ON_ERROR_STOP=1", "-U", "dc_migrator",
                "-d", "device_connect", "-c", sql },
        };
        using var child = Process.Start(start) ?? throw new IOException("Disposable PostgreSQL observer could not start.");
        try
        {
            var read = child.StandardOutput.ReadToEndAsync(ct);
            await child.WaitForExitAsync(ct);
            if (child.ExitCode != 0)
                throw new IOException("Disposable PostgreSQL observer failed.");
            return await read;
        }
        finally
        {
            if (!child.HasExited)
                child.Kill();
        }
    }
}
