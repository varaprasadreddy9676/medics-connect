using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using DeviceConnect.Contracts;

internal sealed class StudioPublicationSigner : IDisposable
{
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    private readonly X509Certificate2 certificate;

    internal StudioPublicationSigner(string cert, string key)
    {
        certificate = X509Certificate2.CreateFromPemFile(cert, key);
        if (!certificate.HasPrivateKey ||
            certificate.Extensions.OfType<X509BasicConstraintsExtension>().ToArray() is not [{ CertificateAuthority: false }] ||
            certificate.Extensions.OfType<X509KeyUsageExtension>().ToArray() is not [var usage] ||
            !usage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature))
        {
            certificate.Dispose();
            throw new InvalidOperationException("The configured Studio publication signer is invalid.");
        }
        Fingerprint = WireJson.Sha256(certificate.RawData);
    }

    internal string Fingerprint { get; }

    internal static void AddConfigured(IServiceCollection services, IConfiguration configuration)
    {
        var cert = configuration["DC_STUDIO_SIGNER_CERT"];
        var key = configuration["DC_STUDIO_SIGNER_KEY"];
        if (string.IsNullOrWhiteSpace(cert) != string.IsNullOrWhiteSpace(key))
            throw new InvalidOperationException("Studio publication requires both signer configuration values.");
        if (!string.IsNullOrWhiteSpace(cert))
            services.AddSingleton(_ => new StudioPublicationSigner(cert, key!));
    }

    internal bool IsValidAt(DateTimeOffset now) =>
        now.UtcDateTime >= certificate.NotBefore.ToUniversalTime() && now.UtcDateTime < certificate.NotAfter.ToUniversalTime();

    internal byte[]? Sign(byte[] exactBytes, DateTimeOffset now)
    {
        if (!IsValidAt(now))
            return null;
        try
        {
            var cms = new SignedCms(new ContentInfo(exactBytes), detached: true);
            cms.ComputeSignature(new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, certificate)
            {
                DigestAlgorithm = new Oid(Sha256Oid),
                IncludeOption = X509IncludeOption.EndCertOnly
            }, silent: true);
            var signature = cms.Encode();
            return signature.Length <= 8192 ? signature : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    public void Dispose() => certificate.Dispose();
}
