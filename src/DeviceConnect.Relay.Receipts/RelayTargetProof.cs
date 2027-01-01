using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;

namespace DeviceConnect.Relay.Receipts;

public static class RelayTargetProof
{
    public static readonly TimeSpan MaximumClockSkew = TimeSpan.FromMinutes(2);

    private const string SignedData = "1.2.840.113549.1.7.2";
    private const string Data = "1.2.840.113549.1.7.1";
    private const string Sha256 = "2.16.840.1.101.3.4.2.1";
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";
    private const string AnyExtendedUsage = "2.5.29.37.0";

    public static string PublicKeySha256(X509Certificate2 certificate) =>
        WireJson.Sha256(certificate.PublicKey.ExportSubjectPublicKeyInfo());

    public static RelayTargetReceiptV2? Verify(RelayTargetReceiptSubmissionV2 submission,
        string pinnedCertificateSha256, string relayClientPublicKeySha256, DateTimeOffset now)
    {
        if (!WireJson.IsDigest(pinnedCertificateSha256) || !WireJson.IsDigest(relayClientPublicKeySha256) ||
            submission.DecodeParts() is not { } parts)
            return null;
        try
        {
            if (!IsDetachedData(parts.Signature))
                return null;
            var cms = new SignedCms(new ContentInfo(parts.Body), detached: true);
            cms.Decode(parts.Signature);
            if (cms.SignerInfos.Count != 1 || cms.Certificates.Count != 1)
                return null;
            using var embeddedCertificate = cms.Certificates[0];
            var signer = cms.SignerInfos[0];
            using var signerCertificate = signer.Certificate;
            if (signerCertificate is null || signer.DigestAlgorithm.Value != Sha256 || signer.CounterSignerInfos.Count != 0 ||
                !embeddedCertificate.RawData.AsSpan().SequenceEqual(signerCertificate.RawData) ||
                WireJson.Sha256(signerCertificate.RawData) != pinnedCertificateSha256 ||
                PublicKeySha256(signerCertificate) == relayClientPublicKeySha256 ||
                !HasSigningPurpose(signerCertificate) || !ValidAt(signerCertificate, now))
                return null;
            cms.CheckSignature(verifySignatureOnly: true);
            var body = JsonSerializer.Deserialize<RelayTargetReceiptV2>(parts.Body, WireJson.Options);
            if (body is null || !body.IsValid())
                return null;
            var observed = DateTimeOffset.ParseExact(body.ObservedAtUtc, WireJson.UtcFormat,
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
            return observed - now <= MaximumClockSkew && ValidAt(signerCertificate, observed) ? body : null;
        }
        catch (Exception ex) when (ex is CryptographicException or AsnContentException or JsonException)
        {
            return null;
        }
    }

    private static bool IsDetachedData(byte[] signature)
    {
        var root = new AsnReader(signature, AsnEncodingRules.DER);
        var content = root.ReadSequence();
        if (content.ReadObjectIdentifier() != SignedData)
            return false;
        var wrapper = content.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
        var signedData = wrapper.ReadSequence();
        signedData.ReadIntegerBytes();
        signedData.ReadSetOf();
        var encapsulated = signedData.ReadSequence();
        if (encapsulated.ReadObjectIdentifier() != Data || encapsulated.HasData)
            return false;
        wrapper.ThrowIfNotEmpty();
        content.ThrowIfNotEmpty();
        root.ThrowIfNotEmpty();
        return true;
    }

    private static bool HasSigningPurpose(X509Certificate2 certificate) =>
        certificate.Extensions.OfType<X509BasicConstraintsExtension>().ToArray() is [{ CertificateAuthority: false }] &&
        certificate.Extensions.OfType<X509KeyUsageExtension>().ToArray() is [var usages] &&
        usages.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature) &&
        !certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .SelectMany(extension => extension.EnhancedKeyUsages.Cast<Oid>())
            .Any(usage => usage.Value is ClientAuthentication or ServerAuthentication or AnyExtendedUsage);

    private static bool ValidAt(X509Certificate2 certificate, DateTimeOffset instant) =>
        instant.UtcDateTime >= certificate.NotBefore.ToUniversalTime() &&
        instant.UtcDateTime <= certificate.NotAfter.ToUniversalTime();
}
