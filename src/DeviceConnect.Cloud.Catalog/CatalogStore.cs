using System.Text.Json;
using DeviceConnect.Contracts;
using Microsoft.AspNetCore.Http;
using Npgsql;

internal readonly record struct CatalogActor(Guid Tenant, Guid Facility, Guid Id);

internal sealed class CatalogStore(NpgsqlDataSource database)
{
    private const string Key = "package_id=@package AND package_version=@version AND platform=@platform";
    private const string Published =
        """
        p.state='PUBLISHED' AND p.signer_valid_until>clock_timestamp() AND t.revoked_at IS NULL
        AND t.valid_until>clock_timestamp() AND t.snapshot_until>clock_timestamp()
        AND p.trust_anchor_digest=encode(sha256(t.issuer_der),'hex') AND NOT (p.chain_digests && t.revoked_digests)
        """;
    private const string PublisherJoin =
        """
        JOIN dc.catalog_publisher t USING (tenant_id,facility_id,publisher_id,signer_digest)
        """;

    internal async Task<IResult> ScopedAsync(HttpContext http, string scope,
        Func<NpgsqlTransaction, CatalogActor, CancellationToken, Task<IResult>> operation, CancellationToken ct)
    {
        var issuer = http.User.FindFirst("iss")?.Value;
        var subject = http.User.FindFirst("sub")?.Value;
        if (issuer is not { Length: > 0 and <= 512 } || subject is not { Length: > 0 and <= 256 } ||
            !http.User.FindAll("scope").SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)).Contains(scope))
            return Error(403, "CATALOG_SCOPE_FORBIDDEN");

        var selection = http.Request.Query["facilityId"];
        if (selection.Count != 0 && (selection.Count != 1 || !WireJson.IsId(selection[0])))
            return Error(400, "INVALID_FACILITY");

        await using var db = await database.OpenConnectionAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        await using var query = Command(tx, """
            SELECT tenant_id,facility_id,actor_id FROM dc.resolve_principal(@issuer,@subject)
            WHERE actor_kind='HUMAN' AND @scope=ANY(allowed_scopes)
                AND (@site='' OR facility_id::text=@site) LIMIT 2
            """, ("issuer", issuer), ("subject", subject), ("scope", scope), ("site", selection.ToString()));
        CatalogActor actor;
        await using (var row = await query.ExecuteReaderAsync(ct))
        {
            if (!await row.ReadAsync(ct))
                return Error(403, "CATALOG_SCOPE_FORBIDDEN");
            actor = new(row.GetGuid(0), row.GetGuid(1), row.GetGuid(2));
            if (await row.ReadAsync(ct))
                return Error(403, "CATALOG_SCOPE_FORBIDDEN");
        }

        await using var bind = Command(tx, """
            SELECT set_config('dc.tenant_id',@tenant,true),set_config('dc.facility_id',@facility,true)
            """, ("tenant", actor.Tenant.ToString("D")), ("facility", actor.Facility.ToString("D")));
        await bind.ExecuteNonQueryAsync(ct);
        var result = await operation(tx, actor, ct);
        await tx.CommitAsync(ct);
        return result;
    }

    internal async Task<IResult> GatewayScopedAsync(string fingerprint, string digest,
        Func<NpgsqlTransaction, CancellationToken, Task<IResult>> operation, CancellationToken ct)
    {
        await using var db = await database.OpenConnectionAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        await using var lookup = Command(tx, "SELECT * FROM dc.resolve_gateway(@fingerprint)", ("fingerprint", fingerprint));
        Guid tenant;
        Guid facility;
        Guid gateway;
        await using (var row = await lookup.ExecuteReaderAsync(ct))
        {
            if (!await row.ReadAsync(ct))
                return Error(403, "CATALOG_GATEWAY_FORBIDDEN");
            tenant = row.GetGuid(0);
            facility = row.GetGuid(1);
            gateway = row.GetGuid(2);
            if (await row.ReadAsync(ct))
                return Error(403, "CATALOG_GATEWAY_FORBIDDEN");
        }

        await using var bind = Command(tx, """
            SELECT set_config('dc.tenant_id',@tenant,true),set_config('dc.facility_id',@facility,true)
            """, ("tenant", tenant.ToString("D")), ("facility", facility.ToString("D")));
        await bind.ExecuteNonQueryAsync(ct);
        await using var grant = Command(tx, """
            SELECT 1 FROM dc.catalog_gateway_download WHERE gateway_id=@gateway AND archive_digest=@digest
                AND expires_at>clock_timestamp() AND revoked_at IS NULL
            """, ("gateway", gateway), ("digest", digest));
        if (await grant.ExecuteScalarAsync(ct) is null)
            return Error(404, "CATALOG_PACKAGE_UNAVAILABLE");

        var result = await operation(tx, ct);
        await tx.CommitAsync(ct);
        return result;
    }

    internal static async Task<PublisherRecord?> ReadPublisherAsync(NpgsqlTransaction tx, string publisher,
        string signer, CancellationToken ct)
    {
        await using var command = Command(tx, """
            SELECT uploader_actor,issuer_der,LEAST(valid_until,snapshot_until),revoked_digests
            FROM dc.catalog_publisher
            WHERE publisher_id=@publisher AND signer_digest=@signer AND revoked_at IS NULL
                AND valid_until>clock_timestamp() AND snapshot_until>clock_timestamp()
                AND NOT signer_digest=ANY(revoked_digests)
            """, ("publisher", publisher), ("signer", signer));
        await using var row = await command.ExecuteReaderAsync(ct);
        return await row.ReadAsync(ct) ? new PublisherRecord(row.GetGuid(0), row.GetFieldValue<byte[]>(1),
            row.GetFieldValue<DateTimeOffset>(2), row.GetFieldValue<string[]>(3)) : null;
    }

    internal static async Task<IResult> InsertAsync(NpgsqlTransaction tx, CatalogActor actor,
        ValidatedCatalogPackage package, byte[] descriptor, byte[] signature, byte[] archive, CancellationToken ct)
    {
        var metadata = package.Metadata;
        var identity = (metadata.PackageId, metadata.Version, metadata.Platform);
        await using var guard = Command(tx, "SELECT pg_advisory_xact_lock(hashtextextended(@scope,0))",
            ("scope", $"catalog:{actor.Tenant:D}:{actor.Facility:D}"));
        await guard.ExecuteNonQueryAsync(ct);
        var existing = await FindAsync(tx, identity, publishedOnly: false, ct);
        if (existing is not null)
        {
            await using var replay = Command(tx, $"SELECT descriptor,submitter_id FROM dc.catalog_package WHERE {Key}", Args(identity));
            await using var row = await replay.ExecuteReaderAsync(ct);
            await row.ReadAsync(ct);
            return existing.ArchiveSha256 == metadata.ArchiveSha256 && existing.ManifestSha256 == metadata.ManifestSha256 &&
                row.GetGuid(1) == actor.Id && row.GetFieldValue<byte[]>(0).AsSpan().SequenceEqual(descriptor)
                ? Json(existing) : Error(409, "CATALOG_VERSION_CONFLICT");
        }

        if (!await DependenciesAsync(tx, metadata, ct))
            return Error(409, "CATALOG_DEPENDENCY_UNAVAILABLE");

        await using var usage = Command(tx, "SELECT count(*),COALESCE(sum(octet_length(archive)),0) FROM dc.catalog_package");
        await using (var row = await usage.ExecuteReaderAsync(ct))
        {
            await row.ReadAsync(ct);
            if (row.GetInt64(0) >= 10_000 || row.GetInt64(1) + archive.Length > 4_294_967_296)
                return Error(409, "CATALOG_QUOTA_FULL");
        }

        await using var insert = Command(tx, """
            INSERT INTO dc.catalog_package (tenant_id,facility_id,package_id,package_version,platform,archive_digest,
                manifest_digest,publisher_id,signer_digest,signer_valid_until,trust_anchor_digest,chain_digests,submitter_id,metadata,descriptor,
                descriptor_signature,archive)
            VALUES (@tenant,@facility,@package,@version,@platform,@archiveDigest,@manifestDigest,@publisher,@signer,
                @signerValidUntil,@anchor,@chain,@actor,@metadata::jsonb,@descriptor,@signature,@archive)
            ON CONFLICT DO NOTHING
            """, Args(identity, ("tenant", actor.Tenant), ("facility", actor.Facility), ("actor", actor.Id),
            ("archiveDigest", metadata.ArchiveSha256), ("manifestDigest", metadata.ManifestSha256),
            ("publisher", metadata.PublisherId), ("signer", metadata.SigningCertificateSha256),
            ("signerValidUntil", package.SignerNotAfter), ("anchor", package.TrustAnchorSha256), ("chain", package.ChainDigests), ("metadata", JsonSerializer.Serialize(metadata, WireJson.Options)),
            ("descriptor", descriptor), ("signature", signature), ("archive", archive)));
        return await insert.ExecuteNonQueryAsync(ct) == 1 ? Json(metadata, 201) : Error(409, "CATALOG_VERSION_CONFLICT");
    }

    internal static async Task<IResult> SearchAsync(NpgsqlTransaction tx, string platform, string term,
        (string Id, string Version, string Platform) after, int limit, CancellationToken ct)
    {
        await using var query = Command(tx, $"""
            SELECT p.metadata::text,p.state,p.revision,p.published_at
            FROM dc.catalog_package p {PublisherJoin}
            WHERE {Published} AND (@filter='' OR p.platform=@filter)
                AND (@term='' OR strpos(lower(p.package_id),@term) > 0
                    OR strpos(lower(p.metadata->>'manufacturer'),@term)>0 OR strpos(lower(p.metadata->>'model'),@term)>0
                    OR strpos(lower(p.metadata->>'protocol'),@term)>0 OR strpos(lower(p.publisher_id),@term)>0)
                AND (p.package_id,p.package_version,p.platform) > (@package,@version,@platform)
            ORDER BY p.package_id,p.package_version,p.platform LIMIT @limit
            """, Args(after, ("filter", platform), ("term", term), ("limit", limit + 1)));
        List<CatalogPackageV3> packages = [];
        await using (var reader = await query.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
                packages.Add(ReadPackage(reader));
        }

        var visible = new List<CatalogPackageV3>();
        foreach (var package in packages.Take(limit))
            if (await DependenciesAsync(tx, package, ct))
                visible.Add(package);
        var cursor = packages.Count > limit ? CatalogRoutes.EncodeCursor(packages[limit - 1]) : null;
        return Json(new CatalogPageV3("3.0", visible.ToArray(), cursor));
    }

    internal static async Task<CatalogPackageV3?> FindAsync(NpgsqlTransaction tx,
        (string Id, string Version, string Platform) identity, bool publishedOnly, CancellationToken ct)
    {
        var visibility = publishedOnly ? "AND " + Published : "";
        await using var query = Command(tx, $"""
            SELECT p.metadata::text,p.state,p.revision,p.published_at FROM dc.catalog_package p {PublisherJoin}
            WHERE {Key} {visibility}
            """, Args(identity));
        await using var row = await query.ExecuteReaderAsync(ct);
        return await row.ReadAsync(ct) ? ReadPackage(row) : null;
    }

    internal static async Task<bool> DependenciesAsync(NpgsqlTransaction tx, CatalogPackageV3 root, CancellationToken ct)
    {
        var visited = new Dictionary<string, (string Version, string Digest)>(StringComparer.Ordinal)
        {
            [root.PackageId] = (root.Version, root.ArchiveSha256)
        };
        var active = new HashSet<string>(StringComparer.Ordinal) { root.PackageId };

        async Task<bool> Walk(CatalogPackageV3 parent, int depth)
        {
            foreach (var dependency in parent.Dependencies)
            {
                if (active.Contains(dependency.PackageId) || depth >= 8 || visited.Count >= 128)
                    return false;
                var key = (dependency.Version, dependency.ArchiveSha256);
                if (visited.TryGetValue(dependency.PackageId, out var found))
                {
                    if (found != key)
                        return false;
                    continue;
                }

                var child = await FindAsync(tx, (dependency.PackageId, dependency.Version, dependency.Platform), true, ct);
                if (child is null || child.ArchiveSha256 != dependency.ArchiveSha256 ||
                    child.SdkMajor != root.SdkMajor || child.SdkMinor > root.SdkMinor ||
                    Version.Parse(child.MinHost) > Version.Parse(root.MinHost) ||
                    Version.Parse(child.MaxHostExclusive) < Version.Parse(root.MaxHostExclusive))
                    return false;

                visited.Add(dependency.PackageId, key);
                active.Add(dependency.PackageId);
                if (!await Walk(child, depth + 1))
                    return false;
                active.Remove(dependency.PackageId);
            }
            return true;
        }

        return await Walk(root, 0);
    }

    internal static async Task<IResult> DecideAsync(NpgsqlTransaction tx, CatalogActor actor,
        (string Id, string Version, string Platform) identity, CatalogDecisionV3 decision, CancellationToken ct)
    {
        var eventId = Guid.Parse(decision.EventId);
        var request = WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(new { identity.Id, identity.Version, identity.Platform, decision }, WireJson.Options));
        var parameters = Args(identity, ("actor", actor.Id), ("event", eventId), ("request", request),
            ("evidence", decision.EvidenceSha256), ("state", decision.State), ("expected", decision.ExpectedRevision));
        await using var fence = Command(tx, "SELECT pg_advisory_xact_lock(hashtextextended(@event,0))",
            ("event", $"catalog:{actor.Tenant}:{actor.Facility}:{eventId}"));
        await fence.ExecuteNonQueryAsync(ct);
        await using (var replay = Command(tx, """
            SELECT request_digest,actor_id FROM dc.catalog_event WHERE event_id=@event
            """, parameters))
        await using (var row = await replay.ExecuteReaderAsync(ct))
        {
            if (await row.ReadAsync(ct))
                return row.GetString(0) == request && row.GetGuid(1) == actor.Id
                    ? Results.NoContent() : Error(409, "CATALOG_EVENT_CONFLICT");
        }

        await using var select = Command(tx, $"""
            SELECT p.metadata::text,p.state,p.revision,p.published_at,p.submitter_id
            FROM dc.catalog_package p WHERE {Key} FOR UPDATE
            """, parameters);
        CatalogPackageV3 current;
        await using (var row = await select.ExecuteReaderAsync(ct))
        {
            if (!await row.ReadAsync(ct))
                return Error(404, "CATALOG_PACKAGE_UNAVAILABLE");
            if (row.GetGuid(4) == actor.Id)
                return Error(403, "CATALOG_INDEPENDENT_REVIEW_REQUIRED");
            current = ReadPackage(row);
        }

        if (current.Revision != decision.ExpectedRevision || !Allowed(current, decision))
            return Error(409, "CATALOG_TRANSITION_REFUSED");

        if (decision.State is "APPROVED" or "PUBLISHED" &&
            (await ReadPublisherAsync(tx, current.PublisherId, current.SigningCertificateSha256, ct) is null ||
                !await DependenciesAsync(tx, current, ct)))
            return Error(409, "CATALOG_TRUST_OR_DEPENDENCY_UNAVAILABLE");

        await using var update = Command(tx, $"""
            UPDATE dc.catalog_package SET state=@state,revision=revision+1,
                published_at=CASE WHEN @state='PUBLISHED' THEN clock_timestamp() ELSE published_at END
            WHERE {Key} AND revision=@expected
            """, parameters);
        await update.ExecuteNonQueryAsync(ct);
        await using var audit = Command(tx, """
            INSERT INTO dc.catalog_event (tenant_id,facility_id,package_id,package_version,platform,event_id,actor_id,
                revision,kind,evidence_digest,request_digest)
            VALUES (current_setting('dc.tenant_id')::uuid,current_setting('dc.facility_id')::uuid,@package,@version,
                @platform,@event,@actor,@expected+1,@state,@evidence,@request)
            """, parameters);
        await audit.ExecuteNonQueryAsync(ct);
        return Results.NoContent();
    }

    private static bool Allowed(CatalogPackageV3 current, CatalogDecisionV3 desired) => (current.State, desired.State) switch
    {
        ("DRAFT", "SCANNED") => desired.EvidenceSha256 == current.ScanSha256,
        ("SCANNED", "TESTED") => desired.EvidenceSha256 == current.TestSha256,
        ("TESTED", "APPROVED") or ("APPROVED", "PUBLISHED") => desired.EvidenceSha256 == current.ManifestSha256,
        ("PUBLISHED", "RETIRED") => true,
        (not ("REVOKED" or "RETIRED"), "REVOKED") => true,
        (not ("REVOKED" or "RETIRED" or "QUARANTINED"), "QUARANTINED") => true,
        _ => false
    };

    private static CatalogPackageV3 ReadPackage(NpgsqlDataReader row) =>
        JsonSerializer.Deserialize<CatalogPackageV3>(row.GetString(0), WireJson.Options)! with
        {
            State = row.GetString(1),
            Revision = row.GetInt32(2),
            PublishedAtUtc = row.IsDBNull(3) ? null : WireJson.Utc(row.GetFieldValue<DateTimeOffset>(3)),
        };

    internal static (string, object)[] Args((string Id, string Version, string Platform) identity,
        params (string, object)[] extra) =>
        [("package", identity.Id), ("version", identity.Version), ("platform", identity.Platform), .. extra];

    internal static NpgsqlCommand Command(NpgsqlTransaction tx, string sql, params (string, object)[] args)
    {
        var command = new NpgsqlCommand(sql, tx.Connection, tx);
        foreach (var (name, value) in args)
            command.Parameters.AddWithValue(name, value);
        return command;
    }

    internal static IResult Error(int status, string code) => Json(new { schemaVersion = "3.0", code }, status);
    internal static IResult Json(object body, int status = 200) => Results.Json(body, WireJson.Options, statusCode: status);
}

internal sealed record PublisherRecord(Guid Uploader, byte[] Certificate, DateTimeOffset TrustExpires, string[] Revoked);
