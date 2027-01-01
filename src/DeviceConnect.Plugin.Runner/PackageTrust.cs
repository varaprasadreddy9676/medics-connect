using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using DeviceConnect.Plugin.Sdk;

namespace DeviceConnect.Plugin.Runner;

public sealed record PublisherTrust(
    string PublisherId,
    X509Certificate2 Authority,
    string SignerCertificateSha256,
    DateTimeOffset RevocationSnapshotExpiresAt,
    IReadOnlySet<string> RevokedCertificateDigests)
{
    private const string CodeSigning = "1.3.6.1.5.5.7.3.3";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";

    public void Verify(byte[] manifest, byte[] signature, DateTimeOffset time)
    {
        if (time >= RevocationSnapshotExpiresAt || !ParserWire.IsDigest(SignerCertificateSha256))
            throw new InvalidDataException("PUBLISHER_TRUST_STALE");

        var cms = new SignedCms(new ContentInfo(manifest), detached: true);
        cms.Decode(signature);
        if (cms.SignerInfos.Count != 1 || cms.SignerInfos[0].DigestAlgorithm.Value != Sha256Oid)
            throw new InvalidDataException("PUBLISHER_SIGNATURE_INVALID");

        var signer = cms.SignerInfos[0].Certificate;
        if (signer is null || ParserWire.Sha256(signer.RawData) != SignerCertificateSha256 ||
            !signer.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                .Any(extension => extension.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == CodeSigning)) ||
            !signer.Extensions.OfType<X509KeyUsageExtension>()
                .Any(extension => extension.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature)))
            throw new InvalidDataException("PUBLISHER_CERTIFICATE_INVALID");

        cms.CheckSignature(verifySignatureOnly: true);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(Authority);
        chain.ChainPolicy.ExtraStore.AddRange(cms.Certificates);
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(CodeSigning));
        chain.ChainPolicy.VerificationTime = time.UtcDateTime;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        // The operator supplies an independently maintained, time-bounded offline revocation snapshot.
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        if (!chain.Build(signer) || chain.ChainElements.Cast<X509ChainElement>().Any(element =>
            RevokedCertificateDigests.Contains(ParserWire.Sha256(element.Certificate.RawData))))
            throw new InvalidDataException("PUBLISHER_CHAIN_REFUSED");
    }
}
