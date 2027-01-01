using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Infrastructure.Postgres;
using Npgsql;

internal static class OwnershipFreshness
{
    internal static void MapOwnershipFreshness(this WebApplication app)
    {
        app.MapPost("/api/v2/edge/ownership/freshness",
            async (HttpContext http, IngressStore ingress, FreshnessSigner signer, CancellationToken ct) =>
            {
                if (!MediaTypeHeaderValue.TryParse(http.Request.ContentType, out var media) ||
                    !string.Equals(media.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
                    http.Request.Headers.ContainsKey("Content-Encoding"))
                    return IngressRoutes.Problem(http, 415, "MEDIA_TYPE_NOT_SUPPORTED");

                try
                {
                    var request = await JsonSerializer.DeserializeAsync<FreshnessRequest>(http.Request.Body, WireJson.Options, ct);
                    if (request is not { SchemaVersion: "2.0" } || !WireJson.IsId(request.ChallengeId) ||
                        !WireJson.IsDigest(request.GrantSha256))
                        return IngressRoutes.Problem(http, 400, "INVALID_OWNERSHIP_CHALLENGE");

                    var state = await ingress.CurrentOwnershipGrantAsync(IngressRoutes.Fingerprint(http), request.GrantSha256, ct);
                    if (state is null)
                        return IngressRoutes.Problem(http, 403, "OWNERSHIP_GRANT_FORBIDDEN");

                    var signed = signer.Sign(request.ChallengeId, request.GrantSha256, state);
                    return signed is null
                        ? IngressRoutes.Problem(http, 503, "FRESHNESS_SIGNER_UNAVAILABLE")
                        : Results.Json(signed, WireJson.Options);
                }
                catch (InvalidGatewayException)
                {
                    return IngressRoutes.Problem(http, 401, "INVALID_IDENTITY");
                }
                catch (JsonException)
                {
                    return IngressRoutes.Problem(http, 400, "INVALID_OWNERSHIP_CHALLENGE");
                }
                catch (NpgsqlException)
                {
                    return IngressRoutes.Problem(http, 503, "STORAGE_UNAVAILABLE");
                }
            });
    }

    private sealed record FreshnessRequest(string SchemaVersion, string ChallengeId, string GrantSha256);
}

internal sealed class FreshnessSigner : IDisposable
{
    private readonly X509Certificate2 certificate;

    internal FreshnessSigner(string publicCertificatePath, string privateKeyPath)
    {
        certificate = X509Certificate2.CreateFromPemFile(publicCertificatePath, privateKeyPath);
        if (!certificate.HasPrivateKey || !certificate.Extensions.OfType<X509KeyUsageExtension>()
            .Any(usage => usage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature)))
        {
            certificate.Dispose();
            throw new InvalidOperationException("The configured freshness certificate cannot sign.");
        }
    }

    internal SignedProof? Sign(string challenge, string digest, OwnershipGrantState grant)
    {
        var expires = new DateTimeOffset(certificate.NotAfter.ToUniversalTime());
        if (grant.TrustedUtc.UtcDateTime < certificate.NotBefore.ToUniversalTime() || expires <= grant.TrustedUtc)
            return null;

        var validUntil = expires < grant.TrustExpiresAtUtc ? expires : grant.TrustExpiresAtUtc;
        if (validUntil <= grant.TrustedUtc)
            return null;

        var content = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = "2.0", challengeId = challenge, grant.GatewayId, grantSha256 = digest,
            grant.TrustEpoch, grant.TrustedUtc, trustExpiresAtUtc = validUntil, active = true
        }, WireJson.Options);
        var cms = new SignedCms(new ContentInfo(content), detached: true);
        var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, certificate)
        {
            DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"),
            IncludeOption = X509IncludeOption.EndCertOnly
        };
        try
        {
            cms.ComputeSignature(signer, silent: true);
            return new(content, cms.Encode());
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    public void Dispose() => certificate.Dispose();
    internal sealed record SignedProof(byte[] Content, byte[] DetachedCms);
}
