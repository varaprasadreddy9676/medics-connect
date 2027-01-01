using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

internal sealed class CaptureSigner : IDisposable
{
    private readonly X509Certificate2 signer;

    internal CaptureSigner(string certificateFile, string privateKeyFile)
    {
        signer = X509Certificate2.CreateFromPemFile(certificateFile, privateKeyFile);
        if (!signer.HasPrivateKey || !signer.Extensions.OfType<X509KeyUsageExtension>()
            .Any(extension => extension.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature)))
        {
            signer.Dispose();
            throw new InvalidOperationException("The configured capture signer cannot sign.");
        }
    }

    internal byte[]? Sign(byte[] content, DateTimeOffset now, DateTimeOffset deadline)
    {
        if (now.UtcDateTime < signer.NotBefore.ToUniversalTime() || deadline.UtcDateTime >= signer.NotAfter.ToUniversalTime())
            return null;
        var cms = new SignedCms(new ContentInfo(content), detached: true);
        try
        {
            cms.ComputeSignature(new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, signer)
            {
                IncludeOption = X509IncludeOption.EndCertOnly,
                DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1")
            }, silent: true);
            return cms.Encode();
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    public void Dispose() => signer.Dispose();
}
