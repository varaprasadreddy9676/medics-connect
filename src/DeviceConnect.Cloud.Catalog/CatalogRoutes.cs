using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Plugin.Runner;
using Microsoft.AspNetCore.WebUtilities;
using Npgsql;

internal static class CatalogRoutes
{
    internal static void MapCatalog(this WebApplication app, bool gatewayDownloads)
    {
        var routes = app.MapGroup("/api/v3/catalog").RequireAuthorization();
        routes.MapGet("/packages", (HttpContext http, CatalogStore store, CancellationToken ct) =>
            store.ScopedAsync(http, "catalog:read", (tx, _, token) => SearchAsync(http, tx, token), ct));
        routes.MapGet("/packages/{packageId}/{version}", Detail);
        routes.MapGet("/packages/{packageId}/{version}/archive", Download);
        routes.MapGet("/packages/{packageId}/{version}/review", Review);
        if (gatewayDownloads)
            app.MapGet("/api/v3/catalog/gateway/packages/{packageId}/{version}/archive", GatewayDownload);
        routes.MapPost("/packages", (HttpContext http, CatalogStore store, CancellationToken ct) =>
            store.ScopedAsync(http, "catalog:submit", (tx, actor, token) => SubmitAsync(http, tx, actor, token), ct));
        routes.MapPost("/packages/{packageId}/{version}/decisions", Decision);
        routes.MapPost("/preflight", Preflight);
    }

    private static Task<IResult> SearchAsync(HttpContext http, NpgsqlTransaction tx, CancellationToken ct)
    {
        if (!Single(http, "q", out var term) || term.Length > 96 || (term.Length > 0 && !CatalogValidation.DisplayName(term)) ||
            !Single(http, "platform", out var platform) || (platform.Length > 0 && !CatalogValidation.Platform(platform)) ||
            !Single(http, "limit", out var size) || !Single(http, "after", out var cursor) ||
            !DecodeCursor(cursor, out var position))
            return Task.FromResult(CatalogStore.Error(400, "INVALID_CATALOG_SEARCH"));

        var limit = 25;
        if (size.Length > 0 && (!int.TryParse(size, NumberStyles.None, CultureInfo.InvariantCulture, out limit) ||
            limit is < 1 or > 50))
            return Task.FromResult(CatalogStore.Error(400, "INVALID_CATALOG_SEARCH"));

        return CatalogStore.SearchAsync(tx, platform, term.ToLowerInvariant(), position, limit, ct);
    }

    private static Task<IResult> Detail(HttpContext http, CatalogStore store, string packageId, string version,
        CancellationToken ct) =>
        CatalogTarget(http, packageId, version, out var id)
            ? store.ScopedAsync(http, "catalog:read", async (tx, _, token) =>
            {
                var package = await CatalogStore.FindAsync(tx, id, true, token);
                return package is not null && await CatalogStore.DependenciesAsync(tx, package, token)
                    ? CatalogStore.Json(package) : CatalogStore.Error(404, "CATALOG_PACKAGE_UNAVAILABLE");
            }, ct)
            : Task.FromResult(CatalogStore.Error(404, "CATALOG_PACKAGE_UNAVAILABLE"));

    private static Task<IResult> Review(HttpContext http, CatalogStore store, string packageId, string version, CancellationToken ct) =>
        CatalogTarget(http, packageId, version, out var id)
            ? store.ScopedAsync(http, "catalog:review", async (tx, _, token) =>
            {
                var package = await CatalogStore.FindAsync(tx, id, false, token);
                return package is null ? CatalogStore.Error(404, "CATALOG_PACKAGE_UNAVAILABLE") : CatalogStore.Json(package);
            }, ct)
            : Task.FromResult(CatalogStore.Error(404, "CATALOG_PACKAGE_UNAVAILABLE"));

    private static async Task<IResult> GatewayDownload(HttpContext http, CatalogStore store, string packageId, string version,
        CancellationToken ct)
    {
        var cert = await http.Connection.GetClientCertificateAsync(ct);
        if (cert is null)
            return CatalogStore.Error(403, "CATALOG_GATEWAY_FORBIDDEN");
        var digest = http.Request.Query["sha256"];
        if (!CatalogTarget(http, packageId, version, out var id) || digest.Count != 1 || !WireJson.IsDigest(digest[0]))
            return CatalogStore.Error(404, "CATALOG_PACKAGE_UNAVAILABLE");
        return await store.GatewayScopedAsync(WireJson.Sha256(cert.RawData), digest[0]!,
            (tx, token) => ArchiveAsync(tx, id, http, token), ct);
    }

    private static Task<IResult> Download(HttpContext http, CatalogStore store, string packageId, string version, CancellationToken ct) =>
        CatalogTarget(http, packageId, version, out var id)
            ? store.ScopedAsync(http, "catalog:download", (tx, _, token) => ArchiveAsync(tx, id, http, token), ct)
            : Task.FromResult(CatalogStore.Error(404, "CATALOG_PACKAGE_UNAVAILABLE"));

    private static async Task<IResult> ArchiveAsync(NpgsqlTransaction tx, (string Id, string Version, string Platform) id,
        HttpContext http, CancellationToken ct)
    {
        var package = await CatalogStore.FindAsync(tx, id, true, ct);
        var digest = http.Request.Query["sha256"];
        if (package is null || digest.Count != 1 || package.ArchiveSha256 != digest[0] ||
            !await CatalogStore.DependenciesAsync(tx, package, ct))
            return CatalogStore.Error(404, "CATALOG_PACKAGE_UNAVAILABLE");

        await using var read = CatalogStore.Command(tx, """
            SELECT archive FROM dc.catalog_package WHERE package_id=@package AND package_version=@version AND platform=@platform
                AND state='PUBLISHED' AND archive_digest=@digest
            """, CatalogStore.Args(id, ("digest", package.ArchiveSha256)));
        if (await read.ExecuteScalarAsync(ct) is not byte[] archive || WireJson.Sha256(archive) != package.ArchiveSha256)
            return CatalogStore.Error(409, "CATALOG_ARCHIVE_INTEGRITY_HOLD");

        var etag = new Microsoft.Net.Http.Headers.EntityTagHeaderValue($"\"{package.ArchiveSha256}\"");
        return Results.File(archive, "application/zip", $"{id.Id}-{id.Version}-{id.Platform}.zip",
            entityTag: etag, enableRangeProcessing: true);
    }

    private static async Task<IResult> Decision(HttpContext http, CatalogStore store, string packageId, string version,
        CancellationToken ct)
    {
        if (!CatalogTarget(http, packageId, version, out var id))
            return CatalogStore.Error(404, "CATALOG_PACKAGE_UNAVAILABLE");

        var decision = await ReadJsonAsync<CatalogDecisionV3>(http, ct);
        if (decision is not { SchemaVersion: "3.0", ExpectedRevision: > 0 and < int.MaxValue } ||
            !WireJson.IsId(decision.EventId) || !WireJson.IsDigest(decision.EvidenceSha256))
            return CatalogStore.Error(400, "INVALID_CATALOG_DECISION");
        var requiredScope = decision.State switch
        {
            "SCANNED" => "catalog:scan",
            "TESTED" => "catalog:test",
            "APPROVED" => "catalog:approve",
            "PUBLISHED" or "RETIRED" => "catalog:publish",
            "REVOKED" or "QUARANTINED" => "catalog:revoke",
            _ => null
        };
        return requiredScope is null ? CatalogStore.Error(400, "INVALID_CATALOG_DECISION") :
            await store.ScopedAsync(http, requiredScope, (tx, actor, token) =>
                CatalogStore.DecideAsync(tx, actor, id, decision, token), ct);
    }

    private static async Task<IResult> Preflight(HttpContext http, CatalogStore store, CancellationToken ct)
    {
        var request = await ReadJsonAsync<CatalogPreflightV3>(http, ct);
        if (request is not { SchemaVersion: "3.0", Ring: "CANARY" or "STABLE", SdkMajor: > 0, SdkMinor: >= 0 } ||
            !CatalogValidation.PackageVersion(request.HostVersion) || !CatalogValidation.Platform(request.Platform) ||
            !WireJson.IsDigest(request.ProfileLockSha256) || !WireJson.IsDigest(request.ArchiveSha256))
            return CatalogStore.Error(400, "INVALID_CATALOG_PREFLIGHT");

        return await store.ScopedAsync(http, "catalog:plan", async (tx, _, token) =>
        {
            IResult Verdict(string state, string reason) => CatalogStore.Json(new CatalogPreflightResultV3("3.0",
                state, reason, request.ProfileLockSha256, request.ArchiveSha256, request.Ring));

            await using var query = CatalogStore.Command(tx, """
                SELECT package_id,package_version,platform FROM dc.catalog_package
                    WHERE archive_digest=@digest AND platform=@target
                """, ("digest", request.ArchiveSha256), ("target", request.Platform));
            (string, string, string) id;
            await using (var row = await query.ExecuteReaderAsync(token))
            {
                if (!await row.ReadAsync(token))
                    return Verdict("BLOCKED", "CATALOG_PACKAGE_UNAVAILABLE");
                id = (row.GetString(0), row.GetString(1), row.GetString(2));
            }
            var package = await CatalogStore.FindAsync(tx, id, true, token);
            if (package is null || !await CatalogStore.DependenciesAsync(tx, package, token))
                return Verdict("BLOCKED", "CATALOG_PACKAGE_UNAVAILABLE");
            var host = Version.Parse(request.HostVersion);
            if (package.SdkMajor != request.SdkMajor || package.SdkMinor > request.SdkMinor ||
                host < Version.Parse(package.MinHost) || host >= Version.Parse(package.MaxHostExclusive))
                return Verdict("BLOCKED", "CATALOG_HOST_INCOMPATIBLE");
            return Verdict("BLOCKED", "SIGNED_PROFILE_AND_HOST_ATTESTATION_REQUIRED");
        }, ct);
    }

    private static async Task<IResult> SubmitAsync(HttpContext http, NpgsqlTransaction tx, CatalogActor actor, CancellationToken ct)
    {
        if (OperatingSystem.IsWindows())
            return CatalogStore.Error(503, "CATALOG_VERIFIER_HOST_UNSUPPORTED");
        if (http.Request.ContentType?.StartsWith("multipart/form-data;", StringComparison.OrdinalIgnoreCase) != true ||
            http.Request.Headers.ContainsKey("Content-Encoding"))
            return CatalogStore.Error(415, "CATALOG_MULTIPART_REQUIRED");

        var temporary = Directory.CreateTempSubdirectory("dc-catalog-incoming-");
        try
        {
            var form = await http.Request.ReadFormAsync(ct);
            if (form.Count != 0 || form.Files.Count != 3 || form.Files.GetFile("archive") is not { Length: > 0 and <= CatalogValidation.ArchiveLimit } upload ||
                form.Files.GetFile("descriptor") is not { Length: > 0 and <= 8192 } descriptor ||
                form.Files.GetFile("signature") is not { Length: >= 256 and <= 32768 } signature)
                return CatalogStore.Error(400, "CATALOG_MULTIPART_INVALID");
            var exact = await ReadFileAsync(descriptor, ct);
            var cms = await ReadFileAsync(signature, ct);
            var catalogDescriptor = CatalogValidation.ReadDescriptor(exact);
            if (!CatalogValidation.Valid(catalogDescriptor))
                return CatalogStore.Error(400, "CATALOG_DESCRIPTOR_INVALID");

            var signer = CatalogValidation.ReadSigner(exact, cms);
            var data = await CatalogStore.ReadPublisherAsync(tx, catalogDescriptor!.PublisherId, signer, ct);
            if (data is null || data.Uploader != actor.Id)
                return CatalogStore.Error(403, "CATALOG_PUBLISHER_UNAVAILABLE");

            using var certificate = X509CertificateLoader.LoadCertificate(data.Certificate);
            var trust = new PublisherTrust(catalogDescriptor.PublisherId, certificate, signer, data.TrustExpires,
                data.Revoked.ToHashSet(StringComparer.Ordinal));
            var archivePath = Path.Combine(temporary.FullName, "archive.zip");
            await using (var output = new FileStream(archivePath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                65_536, FileOptions.Asynchronous))
                await upload.CopyToAsync(output, ct);

            var validated = CatalogValidation.Verify(catalogDescriptor, exact, cms, archivePath, trust, DateTimeOffset.UtcNow);
            var archive = await File.ReadAllBytesAsync(archivePath, ct);
            return await CatalogStore.InsertAsync(tx, actor, validated, exact, cms, archive, ct);
        }
        catch (Exception error) when (error is InvalidDataException or BadHttpRequestException or JsonException or
            CryptographicException or IOException or ArgumentException or InvalidOperationException)
        {
            return CatalogStore.Error(422, "CATALOG_PACKAGE_VERIFICATION_REFUSED");
        }
        finally
        {
            temporary.Delete(recursive: true);
        }
    }

    private static async Task<T?> ReadJsonAsync<T>(HttpContext http, CancellationToken ct) where T : class
    {
        if (http.Request.HasJsonContentType() is false || http.Request.Headers.ContainsKey("Content-Encoding") ||
            http.Request.ContentLength > 8192)
            return null;
        var buffer = new byte[8193];
        var size = await http.Request.Body.ReadAtLeastAsync(buffer, buffer.Length, false, ct);
        if (size > 8192)
            return null;
        try
        {
            return JsonSerializer.Deserialize<T>(buffer.AsSpan(0, size), WireJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static async Task<byte[]> ReadFileAsync(IFormFile file, CancellationToken ct)
    {
        await using var input = file.OpenReadStream();
        var result = new byte[file.Length];
        await input.ReadExactlyAsync(result, ct);
        return result;
    }

    private static bool CatalogTarget(HttpContext http, string package, string version,
        out (string, string, string) id)
    {
        var passes = Single(http, "platform", out var platform);
        id = (package, version, platform);
        return passes && CatalogValidation.PackageId(package) && CatalogValidation.PackageVersion(version) &&
            CatalogValidation.Platform(platform);
    }

    private static bool Single(HttpContext context, string key, out string value)
    {
        var values = context.Request.Query[key];
        value = values.ToString();
        return values.Count <= 1;
    }

    internal static string EncodeCursor(CatalogPackageV3 item) => WebEncoders.Base64UrlEncode(
        Encoding.ASCII.GetBytes($"{item.PackageId}|{item.Version}|{item.Platform}"));

    private static bool DecodeCursor(string cursor, out (string, string, string) position)
    {
        position = ("", "", "");
        if (cursor.Length == 0)
            return true;
        if (cursor.Length > 180)
            return false;
        try
        {
            var bytes = WebEncoders.Base64UrlDecode(cursor);
            var parts = Encoding.ASCII.GetString(bytes).Split('|');
            if (parts.Length != 3 || WebEncoders.Base64UrlEncode(bytes) != cursor ||
                !CatalogValidation.PackageId(parts[0]) || !CatalogValidation.PackageVersion(parts[1]) ||
                !CatalogValidation.Platform(parts[2]))
                return false;
            position = (parts[0], parts[1], parts[2]);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
