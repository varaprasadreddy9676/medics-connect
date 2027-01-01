using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.WindowsService.Enrollment;

internal sealed record EnrollmentPolicy(string SchemaVersion, string Origin, string TenantId, string FacilityId,
    string GatewayId, string HttpsAuthoritySha256, string HttpsCertificateSha256, string ClientAuthoritySha256,
    string? PriorCertificateSha256)
{
    internal bool IsValid() =>
        SchemaVersion == "2.0" && WireJson.IsId(TenantId) && WireJson.IsId(FacilityId) && WireJson.IsId(GatewayId) &&
        WireJson.IsDigest(HttpsAuthoritySha256) && WireJson.IsDigest(HttpsCertificateSha256) &&
        WireJson.IsDigest(ClientAuthoritySha256) && HttpsCertificateSha256 != HttpsAuthoritySha256 &&
        HttpsAuthoritySha256 != ClientAuthoritySha256 &&
        (PriorCertificateSha256 is null || WireJson.IsDigest(PriorCertificateSha256)) &&
        Uri.TryCreate(Origin, UriKind.Absolute, out var endpoint) && endpoint.Scheme == Uri.UriSchemeHttps &&
        endpoint.HostNameType == UriHostNameType.Dns && endpoint.IsWellFormedOriginalString() &&
        endpoint.AbsolutePath == "/" && endpoint.UserInfo.Length == 0 && endpoint.Query.Length == 0 &&
        endpoint.Fragment.Length == 0 && endpoint.AbsoluteUri == Origin;
}

internal sealed class WindowsEnrollmentTrust : IDisposable
{
    internal const string PolicyFile = "enrollment-policy.json";
    internal const string HttpsAuthorityFile = "enrollment-https-authority.cer";
    internal const string ClientAuthorityFile = "enrollment-client-authority.cer";
    internal const string HttpsLeafFile = "enrollment-https-leaf.cer";
    private const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    private readonly X509Certificate2 httpsAuthority;
    private readonly X509Certificate2 clientAuthority;

    private WindowsEnrollmentTrust(EnrollmentPolicy policy, X509Certificate2 httpsAuthority, X509Certificate2 clientAuthority)
    {
        Policy = policy;
        this.httpsAuthority = httpsAuthority;
        this.clientAuthority = clientAuthority;
    }

    internal EnrollmentPolicy Policy { get; }
    internal string Fingerprint => WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(Policy, WireJson.Options));
    internal string CredentialScopeSha256 => WireJson.Sha256(
        JsonSerializer.SerializeToUtf8Bytes(Policy with { PriorCertificateSha256 = null }, WireJson.Options));
    internal Uri RedeemUri => new(new Uri(Policy.Origin), "/api/v2/enrollment/redeem-scoped");

    internal static WindowsEnrollmentTrust? ReadInstalled()
    {
        var path = Path.Combine(InstallerStorage.ConfigDirectory, PolicyFile);
        InstallerStorage.VerifyConfiguration(path);
        if (!File.Exists(path))
            return null;
        var policy = ReadPolicy(path);
        byte[] Authority(string name)
        {
            var authorityPath = Path.Combine(InstallerStorage.ConfigDirectory, name);
            InstallerStorage.VerifyConfiguration(authorityPath);
            return ReadBounded(authorityPath, 8192);
        }
        return Create(policy, Authority(HttpsAuthorityFile), Authority(ClientAuthorityFile));
    }

    internal static WindowsEnrollmentTrust Create(EnrollmentPolicy policy, byte[] https, byte[] client)
    {
        if (!policy.IsValid() || WireJson.Sha256(https) != policy.HttpsAuthoritySha256 ||
            WireJson.Sha256(client) != policy.ClientAuthoritySha256)
            throw new InvalidDataException("Approved enrollment trust does not match the policy.");
        var httpsRoot = X509CertificateLoader.LoadCertificate(https);
        X509Certificate2? clientRoot = null;
        try
        {
            clientRoot = X509CertificateLoader.LoadCertificate(client);
            if (!httpsRoot.RawData.AsSpan().SequenceEqual(https) || !clientRoot.RawData.AsSpan().SequenceEqual(client) ||
                !IsAuthority(httpsRoot) || !IsAuthority(clientRoot) ||
                httpsRoot.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(clientRoot.PublicKey.ExportSubjectPublicKeyInfo()))
                throw new CryptographicException("HTTPS and issued credentials require distinct approved CA keys.");
            return new(policy, httpsRoot, clientRoot);
        }
        catch
        {
            httpsRoot.Dispose();
            clientRoot?.Dispose();
            throw;
        }
    }

    internal static EnrollmentPolicy ReadPolicy(string path) =>
        JsonSerializer.Deserialize<EnrollmentPolicy>(ReadBounded(path, 4096), WireJson.Options)
            ?? throw new InvalidDataException("Enrollment trust is missing.");

    internal bool VerifyServerLeaf(byte[] exactCertificate, DateTimeOffset now)
    {
        if (WireJson.Sha256(exactCertificate) != Policy.HttpsCertificateSha256)
            return false;
        using var certificate = X509CertificateLoader.LoadCertificate(exactCertificate);
        if (!certificate.RawData.AsSpan().SequenceEqual(exactCertificate) || certificate.HasPrivateKey ||
            certificate.Extensions.OfType<X509BasicConstraintsExtension>().SingleOrDefault() is not { CertificateAuthority: false } ||
            !certificate.MatchesHostname(new Uri(Policy.Origin).IdnHost, allowWildcards: false, allowCommonName: false))
            return false;
        using var chain = new X509Chain { ChainPolicy = ChainPolicy(httpsAuthority, ServerAuthentication) };
        chain.ChainPolicy.VerificationTime = now.UtcDateTime;
        return chain.Build(certificate);
    }

    internal HttpClient OpenHttp(X509Certificate2? prior)
    {
        var tls = new SslClientAuthenticationOptions
        {
            CertificateChainPolicy = ChainPolicy(httpsAuthority, ServerAuthentication),
            RemoteCertificateValidationCallback = (_, certificate, _, errors) => errors == SslPolicyErrors.None &&
                certificate is not null && WireJson.Sha256(certificate.GetRawCertData()) == Policy.HttpsCertificateSha256,
        };
        if (prior is not null)
            tls.ClientCertificates = new X509CertificateCollection { prior };
        return new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false, UseProxy = false, UseCookies = false,
            ConnectTimeout = TimeSpan.FromSeconds(5), MaxResponseHeadersLength = 8, SslOptions = tls,
        })
        {
            Timeout = TimeSpan.FromSeconds(15),
        };
    }

    internal bool VerifyCertificate(X509Certificate2 certificate, RSA pendingKey, DateTimeOffset now)
    {
        using var certKey = certificate.GetRSAPublicKey();
        var expected = new X500DistinguishedName($"CN=Device Connect Gateway {Policy.GatewayId}");
        if (certKey is null || !certKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(pendingKey.ExportSubjectPublicKeyInfo()) ||
            !certificate.SubjectName.RawData.AsSpan().SequenceEqual(expected.RawData) ||
            !certificate.IssuerName.RawData.AsSpan().SequenceEqual(clientAuthority.SubjectName.RawData) ||
            certificate.Extensions.OfType<X509BasicConstraintsExtension>().SingleOrDefault() is not { CertificateAuthority: false } ||
            certificate.Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault() is not { KeyUsages: X509KeyUsageFlags.DigitalSignature } ||
            certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().SingleOrDefault()?.EnhancedKeyUsages
                is not { Count: 1 } purposes || purposes[0].Value != ClientAuthentication ||
            now.UtcDateTime < certificate.NotBefore.ToUniversalTime() || now.UtcDateTime >= certificate.NotAfter.ToUniversalTime())
            return false;
        using var chain = new X509Chain { ChainPolicy = ChainPolicy(clientAuthority, ClientAuthentication) };
        chain.ChainPolicy.VerificationTime = now.UtcDateTime;
        return chain.Build(certificate) && chain.ChainElements.Count == 2 &&
            WireJson.Sha256(chain.ChainElements[1].Certificate.RawData) == Policy.ClientAuthoritySha256;
    }

    private static X509ChainPolicy ChainPolicy(X509Certificate2 authority, string usage)
    {
        // The installed authority is the trust anchor. Enrollment and ingress perform exact gateway revocation in PostgreSQL.
        var chain = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust, DisableCertificateDownloads = true,
            RevocationMode = X509RevocationMode.NoCheck,
        };
        chain.CustomTrustStore.Add(authority);
        chain.ApplicationPolicy.Add(new Oid(usage));
        return chain;
    }

    private static bool IsAuthority(X509Certificate2 cert) => !cert.HasPrivateKey &&
        cert.Extensions.OfType<X509BasicConstraintsExtension>().SingleOrDefault() is { CertificateAuthority: true } &&
        cert.Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault() is { } usage &&
        usage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign);

    internal static byte[] ReadBounded(string path, int limit)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (file.Length is < 1 || file.Length > limit)
            throw new InvalidDataException("Approved enrollment trust exceeds its bounds.");
        var bytes = new byte[(int)file.Length];
        file.ReadExactly(bytes);
        return bytes;
    }

    public void Dispose()
    {
        httpsAuthority.Dispose();
        clientAuthority.Dispose();
    }
}
