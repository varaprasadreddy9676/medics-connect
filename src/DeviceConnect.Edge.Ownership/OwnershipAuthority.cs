using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.Ownership;

public sealed record OwnershipAuthority(OwnershipAuthorityRole Role, string SignerSha256,
    DateTimeOffset TrustExpiresAtUtc, bool Revoked)
{
    public T Verify<T>(SignedOwnershipDocument document, OwnershipAuthorityRole requiredRole,
        DateTimeOffset trustedTime, int maxBodyBytes = 16_384) where T : class
    {
        if (requiredRole != Role || Revoked || trustedTime >= TrustExpiresAtUtc ||
            !WireJson.IsDigest(SignerSha256) || document.Content.Length is 0 ||
            document.Content.Length > maxBodyBytes || document.DetachedCms.Length is < 256 or > 32_768)
            throw new OwnershipRefusedException("SIGNING_AUTHORITY_REFUSED");

        try
        {
            var cms = new SignedCms(new ContentInfo(document.Content), detached: true);
            cms.Decode(document.DetachedCms);
            if (cms.SignerInfos.Count != 1 ||
                cms.SignerInfos[0] is not { Certificate: { } signer, DigestAlgorithm.Value: "2.16.840.1.101.3.4.2.1" } ||
                !CryptographicOperations.FixedTimeEquals(signer.GetCertHash(HashAlgorithmName.SHA256),
                    Convert.FromHexString(SignerSha256)) ||
                !signer.Extensions.OfType<X509KeyUsageExtension>()
                    .Any(usage => usage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature)) ||
                trustedTime.UtcDateTime < signer.NotBefore.ToUniversalTime() ||
                trustedTime.UtcDateTime >= signer.NotAfter.ToUniversalTime())
                throw new OwnershipRefusedException("SIGNER_REFUSED");

            cms.CheckSignature(verifySignatureOnly: true);
            return JsonSerializer.Deserialize<T>(document.Content, WireJson.Options)
                ?? throw new OwnershipRefusedException("SIGNED_DOCUMENT_INVALID");
        }
        catch (Exception error) when (error is CryptographicException or JsonException)
        {
            throw new OwnershipRefusedException("SIGNED_DOCUMENT_INVALID");
        }
    }
}
