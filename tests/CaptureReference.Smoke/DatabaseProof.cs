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
