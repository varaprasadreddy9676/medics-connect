using System.Globalization;
using System.Text.Json;
using DeviceConnect.Contracts;
using Npgsql;

internal sealed partial class ReviewStore
{
    private static async Task AppendEligibleCaptureAsync(NpgsqlTransaction tx, Principal principal,
        CapturePolicyInput input, CaptureOutcome outcome, CancellationToken ct)
    {
        var candidate = input.Candidate ?? throw new InvalidOperationException("Eligible capture candidate is unavailable.");
        var destination = outcome.DestinationId ?? throw new InvalidOperationException("Eligible capture route is unavailable.");
        var policy = outcome.PolicyId ?? throw new InvalidOperationException("Eligible capture policy is unavailable.");
        var context = (await Rows(tx, """
            SELECT i.identifier_type,i.external_identifier,i.subject_issuer,i.subject_identifier,v.source_version,
                v.source_evidence_sha256
            FROM dc.context_issuance i
            JOIN dc.context_issuance_version v USING (tenant_id,facility_id,context_id)
            WHERE i.tenant_id=@tenant AND i.facility_id=@facility AND i.context_id=@context
                AND i.issuance_id=@issuance AND i.issuer=@issuer AND v.version=@version
            """, r => new CanonicalCaptureContextV2(candidate.Context.ContextId, candidate.Context.IssuanceId,
                candidate.Context.Version, r.GetInt64(4).ToString(CultureInfo.InvariantCulture), r.GetString(5),
                new(candidate.Context.Issuer, r.GetString(0), r.GetString(1)),
                r.IsDBNull(2) ? null : new(r.GetString(2), "PATIENT", r.GetString(3))), ct, Scope(principal,
                    ("context", candidate.Context.ContextId), ("issuance", candidate.Context.IssuanceId),
                    ("issuer", candidate.Context.Issuer), ("version", candidate.Context.Version)))).Single();

        var result = Guid.NewGuid();
        var representation = new CanonicalCaptureV2("2.0", result, 1, "SYNTHETIC_CAPTURE", context,
            new("REFERENCE_CAPTURE", [
                CanonicalCaptureObservationV2.ReferenceDecimal(1, "R", "RIGHT", candidate.RightLexeme),
                CanonicalCaptureObservationV2.ReferenceDecimal(2, "L", "LEFT", candidate.LeftLexeme)
            ]),
            new(input.RawId, input.ReceiptId, candidate.SourceMessageId, candidate.SourceStatus, candidate.Mode,
                candidate.CommandId, candidate.SessionId, input.GatewayId, input.DeviceId, input.AssignmentId,
                input.Generation.ToString(CultureInfo.InvariantCulture), input.Sequence.ToString(CultureInfo.InvariantCulture),
                input.PayloadSha256, input.ProfileLock, candidate.AttemptId,
                RequiredProvenance(candidate.ParserPackageVersion), RequiredProvenance(candidate.ParserManifestSha256),
                RequiredProvenance(candidate.ParserPackageSha256), candidate.MappingVersion, candidate.CandidateSha256,
                candidate.SourceCapturedAtUtc is { } asserted
                    ? new("DEVICE_ASSERTED", asserted, "MILLISECOND") : new("UNAVAILABLE", null, null),
                candidate.GatewayReceivedAtUtc, candidate.CloudReceivedAtUtc),
            new("TECHNICALLY_ELIGIBLE", outcome.EvaluationId, input.PayloadSha256, policy,
                outcome.PolicyVersion ?? throw new InvalidOperationException("Eligible capture policy version is unavailable."),
                outcome.EvaluatorId, outcome.ReasonCode, WireJson.Utc(outcome.RecordedAtUtc)));
        var bytes = JsonSerializer.SerializeToUtf8Bytes(representation, WireJson.Options);

        // Serialize cursor allocation and commits within one destination. Rollback leaves no hole.
        var route = $"capture-cursor:{principal.Tenant:D}:{principal.Facility:D}:{destination:D}";
        await Execute(tx, "SELECT pg_advisory_xact_lock(hashtextextended(@route,0))", ct, ("route", route));
        var directEnabled = Environment.GetEnvironmentVariable("DC_CAPTURE_DIRECT_ENABLED") == "1";
        // Older relay-only schemas have no capture_transport column. An installed direct
        // destination still requires its enabled delivery profile even when the flag is off.
        var captureTransport = (await Rows(tx, """
            SELECT COALESCE(to_jsonb(d)->>'capture_transport','PRIVATE_RELAY')
            FROM dc.destination d
            WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination AND enabled
            """, row => row.GetString(0), ct, Scope(principal, ("destination", destination)))).SingleOrDefault();
        if (captureTransport is not ("PRIVATE_RELAY" or "DIRECT") || (captureTransport == "DIRECT" && !directEnabled))
            throw new CaptureDirectRouteUnavailableException();

        await Execute(tx, """
            INSERT INTO dc.capture_result_revision (tenant_id,facility_id,result_id,revision,raw_id,evaluation_id,
                destination_id,representation,representation_sha256)
            VALUES (@tenant,@facility,@result,1,@raw,@evaluation,@destination,@body,@digest)
            """, ct, Scope(principal, ("result", result), ("raw", input.RawId), ("evaluation", outcome.EvaluationId),
                ("destination", destination), ("body", bytes), ("digest", WireJson.Sha256(bytes))));
        var eventId = Guid.NewGuid();

        if (captureTransport == "DIRECT")
        {
            var directRoutes = await Rows(tx, """
                SELECT route_id FROM dc.capture_direct_route
                WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination
                    AND capture_transport='DIRECT' AND enabled
                """, row => row.GetGuid(0), ct, Scope(principal, ("destination", destination)));
            if (directRoutes.Count != 1)
                throw new CaptureDirectRouteUnavailableException();

            var cursor = (await Rows(tx, """
                SELECT COALESCE(MAX(cursor),0)+1 FROM dc.capture_result_event
                WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination
                """, row => row.GetInt64(0), ct, Scope(principal, ("destination", destination)))).Single();
            var createdAt = WireJson.Utc(outcome.RecordedAtUtc);
            var canonicalEvent = new CanonicalCaptureEventV2("2.0", eventId, destination,
                cursor.ToString(CultureInfo.InvariantCulture), CanonicalCaptureEventV2.EligibleEventType, result, 1,
                WireJson.Sha256(bytes), CanonicalCaptureEventV2.PathFor(result, 1), createdAt);
            var eventBody = JsonSerializer.SerializeToUtf8Bytes(canonicalEvent, WireJson.Options);
            await Execute(tx, """
                INSERT INTO dc.capture_result_event (tenant_id,facility_id,destination_id,cursor,event_id,result_id,revision,created_at)
                VALUES (@tenant,@facility,@destination,@cursor,@event,@result,1,@created)
                """, ct, Scope(principal, ("destination", destination), ("cursor", cursor), ("event", eventId),
                    ("result", result), ("created", outcome.RecordedAtUtc)));
            await Execute(tx, """
                INSERT INTO dc.capture_direct_delivery
                    (tenant_id,facility_id,destination_id,event_id,route_id,event_body,event_body_sha256)
                VALUES (@tenant,@facility,@destination,@event,@route,@body,@digest)
                """, ct, Scope(principal, ("destination", destination), ("event", eventId),
                    ("route", directRoutes[0]), ("body", eventBody), ("digest", WireJson.Sha256(eventBody))));
        }
        else
        {
            await Execute(tx, """
                INSERT INTO dc.capture_result_event (tenant_id,facility_id,destination_id,cursor,event_id,result_id,revision,created_at)
                SELECT @tenant,@facility,@destination,COALESCE(MAX(cursor),0)+1,@event,@result,1,@created
                FROM dc.capture_result_event WHERE tenant_id=@tenant AND facility_id=@facility AND destination_id=@destination
                """, ct, Scope(principal, ("destination", destination), ("event", eventId),
                    ("result", result), ("created", outcome.RecordedAtUtc)));
        }
    }

    private static string RequiredProvenance(string? value) =>
        value ?? throw new InvalidOperationException("Eligible capture parser provenance is unavailable.");

    internal static async Task<Reply> ReadCanonicalCaptureAsync(NpgsqlTransaction tx, Principal principal,
        Guid resultId, int revision, CancellationToken ct)
    {
        if (principal.Destination is not { } destination || revision is not (1 or 2))
            return Reply.Error(404, "NOT_FOUND");
        var values = await Rows(tx, """
            SELECT r.representation FROM dc.capture_result_revision r
            JOIN dc.destination d USING (tenant_id,facility_id,destination_id)
            WHERE r.tenant_id=@tenant AND r.facility_id=@facility AND r.destination_id=@destination
                AND r.result_id=@result AND r.revision=@revision AND d.enabled
            """, r => r.GetFieldValue<byte[]>(0), ct, Scope(principal, ("destination", destination),
                ("result", resultId), ("revision", revision)));
        if (values.Count != 1)
            return Reply.Error(404, "NOT_FOUND");
        return new Reply(200, null, null, values[0]);
    }

    internal static async Task<Reply> ReadCaptureFeedAsync(NpgsqlTransaction tx, Principal principal,
        long after, int limit, CancellationToken ct)
    {
        if (principal.Destination is not { } destination)
            return Reply.Error(404, "NOT_FOUND");
        var rows = await Rows(tx, """
            SELECT e.event_id,e.cursor,e.result_id,e.revision,r.representation_sha256,e.created_at
            FROM dc.capture_result_event e
            JOIN dc.capture_result_revision r USING (tenant_id,facility_id,destination_id,result_id,revision)
            JOIN dc.destination d USING (tenant_id,facility_id,destination_id)
            WHERE e.tenant_id=@tenant AND e.facility_id=@facility AND e.destination_id=@destination
                AND e.cursor>@after AND d.enabled
            ORDER BY e.cursor LIMIT @limit
            """, r => new CanonicalCaptureEventV2("2.0", r.GetGuid(0), destination,
                r.GetInt64(1).ToString(CultureInfo.InvariantCulture), CanonicalCaptureEventV2.TypeForRevision(r.GetInt32(3)),
                r.GetGuid(2), r.GetInt32(3), r.GetString(4),
                CanonicalCaptureEventV2.PathFor(r.GetGuid(2), r.GetInt32(3)),
                WireJson.Utc(r.GetDateTime(5))), ct, Scope(principal,
                    ("destination", destination), ("after", after), ("limit", limit + 1)));
        var items = rows.Take(limit).ToArray();
        return Reply.Body(200, new CanonicalCaptureFeedV2("2.0", items,
            items.LastOrDefault()?.Cursor ?? after.ToString(CultureInfo.InvariantCulture), rows.Count > limit));
    }
}

internal sealed class CaptureDirectRouteUnavailableException : Exception
{
}
