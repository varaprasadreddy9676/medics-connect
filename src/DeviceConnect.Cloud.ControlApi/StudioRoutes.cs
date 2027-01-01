using DeviceConnect.Contracts;
using DeviceConnect.Studio;
using Npgsql;

internal static partial class ControlRoutes
{
    private static void MapReferenceStudio(RouteGroupBuilder scoped)
    {
        scoped.MapGet("/v1/studio/authority", (HttpContext http, ReviewStore store, CancellationToken ct) =>
            Run(http, store, "studio:preview", "HUMAN", (transaction, principal) =>
            {
                var token = ReadActor(http, out _);
                return Task.FromResult(Reply.Body(200, new
                {
                    actorId = principal.Actor,
                    scopes = principal.Scopes.Intersect(token?.Scopes ?? [], StringComparer.Ordinal)
                        .Where(scope => scope.StartsWith("studio:", StringComparison.Ordinal)).ToArray()
                }));
            }, ct));
        scoped.MapGet("/v1/studio/reference-profiles/{lockSha256}", (HttpContext http, ReviewStore store,
            string lockSha256, CancellationToken ct) =>
        {
            if (!WireJson.IsDigest(lockSha256))
                return Task.FromResult(Format(http, Reply.Error(404, "STUDIO_REFERENCE_UNAVAILABLE")));
            return Run(http, store, "studio:preview", "HUMAN", async (tx, principal) =>
            {
                var parser = await ReviewStore.StudioReferenceAsync(tx, principal, lockSha256, ct);
                return parser is not null ? Reply.Body(200, parser) : Reply.Error(404, "STUDIO_REFERENCE_UNAVAILABLE");
            }, ct);
        });

        scoped.MapPost("/v1/studio/reference-preview", (HttpContext http, ReviewStore store,
            StudioFixtureApproval approval, CancellationToken ct) =>
            Write<ReferenceStudioRequest>(http, store, "studio:preview", "HUMAN", false,
                request => request.IsValid(), (tx, principal, request, _) =>
                    ReviewStore.PreviewStudioAsync(tx, principal, request, approval, ct), ct));
    }
}

internal sealed record ReferenceStudioRequest(string SchemaVersion, string ReferenceProfileLockSha256,
    StudioReferenceDraftV1 Draft, StudioFixtureV1[] Fixtures)
{
    internal bool IsValid() => SchemaVersion == "1.0" && WireJson.IsDigest(ReferenceProfileLockSha256) &&
        Draft is not null && Fixtures is { Length: >= 1 and <= 12 };
}

internal sealed partial class ReviewStore
{
    internal static async Task<Reply> PreviewStudioAsync(NpgsqlTransaction tx, Principal principal,
        ReferenceStudioRequest request, StudioFixtureApproval approval, CancellationToken ct)
    {
        if (approval.Normalize(request.Fixtures) is not { } fixtures)
            return Reply.Error(422, "STUDIO_SYNTHETIC_FIXTURE_REQUIRED");

        var parser = await StudioReferenceAsync(tx, principal, request.ReferenceProfileLockSha256, ct);
        return parser is not null ? Reply.Body(200, ReferenceStudio.Preview(request.Draft, parser, fixtures)) :
            Reply.Error(404, "STUDIO_REFERENCE_UNAVAILABLE");
    }

    internal static async Task<StudioReferenceParserV1?> StudioReferenceAsync(NpgsqlTransaction tx, Principal principal,
        string profile, CancellationToken ct)
    {
        var rows = await Rows(tx, """
            SELECT p.plugin_id,p.package_version,p.parser_manifest_sha256,p.parser_package_sha256,p.mapping_version
            FROM dc.capture_parse_profile p
            JOIN dc.profile_lock l USING (tenant_id,facility_id,profile_lock)
            WHERE p.tenant_id=@tenant AND p.facility_id=@facility AND p.profile_lock=@profile
                AND p.revoked_at IS NULL AND l.revoked_at IS NULL
                AND (l.plugin_id,l.package_version,l.manifest_sha256,l.parser_package_sha256,l.mapping_version)=
                    (p.plugin_id,p.package_version,p.parser_manifest_sha256,p.parser_package_sha256,p.mapping_version)
            """, r => new StudioReferenceParserV1(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3),
                r.GetString(4)), ct, Scope(principal, ("profile", profile)));
        return rows.SingleOrDefault();
    }
}
