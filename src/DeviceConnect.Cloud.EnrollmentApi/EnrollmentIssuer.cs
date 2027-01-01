using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DeviceConnect.Contracts;

namespace DeviceConnect.Cloud.EnrollmentApi;

public sealed class EnrollmentIssuer
{
    private const string ClientAuth = "1.3.6.1.5.5.7.3.2";
    private readonly X509Certificate2 authority;
    private readonly object signing = new();

    public EnrollmentIssuer(X509Certificate2 authority)
    {
        this.authority = authority;
        using var key = authority.GetRSAPrivateKey();
        if (key is null || key.KeySize < 3072 ||
            !authority.Extensions.OfType<X509BasicConstraintsExtension>().Any(basic => basic.CertificateAuthority) ||
            !authority.Extensions.OfType<X509KeyUsageExtension>().Any(usage => usage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign)))
            throw new InvalidOperationException("The configured enrollment issuer requires an RSA CA with certificate-signing permission.");
    }

    public IssuedClientCertificate? Issue(Guid grant, Guid gateway, string nonce, byte[] csr, byte[] proof,
        X509Certificate2? prior, DateTimeOffset timestamp)
    {
        if (grant == Guid.Empty || gateway == Guid.Empty || !EnrollmentV2.TryToken(nonce, out _) ||
            csr.Length is < 1 or > EnrollmentV2.MaxCsrBytes || proof.Length is < 1 or > EnrollmentV2.MaxProofBytes)
            return null;

        var now = timestamp.ToUniversalTime();
        var validUntil = new DateTimeOffset(authority.NotAfter.ToUniversalTime());
        var end = now.AddDays(30);
        if (validUntil < end)
            end = validUntil;
        end = DateTimeOffset.FromUnixTimeSeconds(end.ToUnixTimeSeconds());
        if (now.UtcDateTime < authority.NotBefore.ToUniversalTime() || end - now < TimeSpan.FromMinutes(10))
            throw new CryptographicException("The enrollment issuer is outside its permitted signing window.");

        PublicKey publicKey;
        try
        {
            var loaded = CertificateRequest.LoadSigningRequest(csr.AsSpan(), HashAlgorithmName.SHA256,
                out var read, CertificateRequestLoadOptions.Default, RSASignaturePadding.Pkcs1);
            if (read != csr.Length)
                return null;
            publicKey = loaded.PublicKey;
            using var candidate = publicKey.GetRSAPublicKey();
            if (candidate is null || candidate.KeySize is not (3072 or 4096) ||
                (prior is not null && publicKey.ExportSubjectPublicKeyInfo().AsSpan()
                    .SequenceEqual(prior.PublicKey.ExportSubjectPublicKeyInfo())) ||
                !candidate.VerifyData(EnrollmentV2.ProofMessage(grant, nonce, csr), proof, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                return null;
        }
        catch (CryptographicException)
        {
            return null;
        }

        // Retain only the verified public key. Never accept the CSR's subject or requested extensions.
        var request = new CertificateRequest(new X500DistinguishedName($"CN=Device Connect Gateway {gateway:D}"),
            publicKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(ClientAuth) }, critical: true));

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] = (byte)((serial[0] & 0x3f) | 0x40);
        var start = now.AddSeconds(-30);
        var firstAuthoritative = new DateTimeOffset(authority.NotBefore.ToUniversalTime());
        if (firstAuthoritative > start)
            start = firstAuthoritative;
        lock (signing)
        {
            using var issued = request.Create(authority, start, end, serial);
            return new(issued.RawData, issued.NotAfter.ToUniversalTime());
        }
    }

    public static bool ValidatePrior(X509Certificate2 certificate, X509Certificate2 issuer, X509Certificate2? legacyRoot)
    {
        if (!certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .Any(extension => extension.EnhancedKeyUsages.Cast<Oid>().Any(usage => usage.Value == ClientAuth)) ||
            certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(extension => extension.CertificateAuthority))
            return false;
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(issuer);
        if (legacyRoot is not null)
            chain.ChainPolicy.CustomTrustStore.Add(legacyRoot);
        // Exact gateway acceptance/revocation is enforced by PostgreSQL after TLS possession.
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ClientAuth));
        return chain.Build(certificate);
    }
}

public sealed record IssuedClientCertificate(byte[] Der, DateTimeOffset ValidUntil);
