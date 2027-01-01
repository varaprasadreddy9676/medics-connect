using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DeviceConnect.Contracts;

public sealed record DirectCaptureReceiptV2(string SchemaVersion, string Type, Guid TenantId, Guid FacilityId,
    Guid RouteId, Guid DestinationId, Guid EventId, Guid ResultId, int Revision, string RepresentationSha256,
    Guid AttemptId, Guid ApplicationReceiptId,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? ExternalCommitId = null, string ObservedAtUtc = "",
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? RejectionCode = null)
{
    public const string ApplicationConfirmed = "DIRECT_CAPTURE_APPLICATION_CONFIRMED";

    public const string ApplicationRejected = "DIRECT_CAPTURE_APPLICATION_REJECTED";

    public bool IsValid() => SchemaVersion == "2.0" && TenantId != Guid.Empty &&
        FacilityId != Guid.Empty && RouteId != Guid.Empty && DestinationId != Guid.Empty && EventId != Guid.Empty &&
        ResultId != Guid.Empty && Revision > 0 && WireJson.IsDigest(RepresentationSha256) && AttemptId != Guid.Empty &&
        ApplicationReceiptId != Guid.Empty && WireJson.IsUtc(ObservedAtUtc) && Type switch
        {
            ApplicationConfirmed => ExternalCommitId is { } commit && commit != Guid.Empty && RejectionCode is null,
            ApplicationRejected => ExternalCommitId is null &&
                RejectionCode is ("TARGET_REJECTED" or "TARGET_CONTEXT_INVALID" or "TARGET_VALIDATION_FAILED"),
            _ => false
        };
}

public static class DirectCaptureReceiptProof
{
    private const int SignatureBytes = 64;
    private const string P256 = "1.2.840.10045.3.1.7";
    private static readonly TimeSpan MaximumFutureSkew = TimeSpan.FromMinutes(2);

    public static bool IsApprovedSigner(X509Certificate2 certificate, DateTimeOffset now)
    {
        using var key = certificate.GetECDsaPublicKey();
        return key is not null && IsP256(key) && CanSign(certificate, now);
    }

    public static byte[] Sign(DirectCaptureReceiptV2 receipt, X509Certificate2 applicationCertificate)
    {
        using var key = applicationCertificate.GetECDsaPrivateKey();
        if (!receipt.IsValid() || !TryObservedTime(receipt, out var observed) || !CanSign(applicationCertificate, observed) ||
            key is null || !IsP256(key))
            throw new CryptographicException("Direct capture receipt signer or payload was refused.");

        var body = JsonSerializer.SerializeToUtf8Bytes(receipt, WireJson.Options);
        var signature = key.SignData(body, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return new RelayTargetReceiptSubmissionV2(Convert.ToBase64String(body), Convert.ToBase64String(signature)).Encode();
    }

    public static DirectCaptureReceiptV2? Verify(ReadOnlySpan<byte> envelope, X509Certificate2 approvedCertificate, DateTimeOffset now)
    {
        if (RelayTargetReceiptSubmissionV2.Decode(envelope)?.DecodeParts() is not { } proof ||
            proof.Signature.Length != SignatureBytes || !CanSign(approvedCertificate, now))
            return null;

        try
        {
            using var key = approvedCertificate.GetECDsaPublicKey();
            if (key is null || !IsP256(key) || !key.VerifyData(proof.Body, proof.Signature, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                return null;

            var receipt = JsonSerializer.Deserialize<DirectCaptureReceiptV2>(proof.Body, WireJson.Options);
            return receipt is not null && receipt.IsValid() && TryObservedTime(receipt, out var observed) &&
                observed - now <= MaximumFutureSkew && CanSign(approvedCertificate, observed) ? receipt : null;
        }
        catch (Exception error) when (error is CryptographicException or JsonException)
        {
            return null;
        }
    }

    private static bool TryObservedTime(DirectCaptureReceiptV2 receipt, out DateTimeOffset observed) =>
        DateTimeOffset.TryParseExact(receipt.ObservedAtUtc, WireJson.UtcFormat, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal, out observed);

    private static bool IsP256(ECDsa key) => key.ExportParameters(false).Curve.Oid.Value == P256;

    private static bool CanSign(X509Certificate2 certificate, DateTimeOffset instant) =>
        instant.UtcDateTime >= certificate.NotBefore.ToUniversalTime() && instant.UtcDateTime < certificate.NotAfter.ToUniversalTime() &&
        certificate.Extensions.OfType<X509BasicConstraintsExtension>().ToArray() is [{ CertificateAuthority: false }] &&
        certificate.Extensions.OfType<X509KeyUsageExtension>().ToArray() is [var usage] &&
        usage.KeyUsages == X509KeyUsageFlags.DigitalSignature &&
        !certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any();
}

public sealed record DirectCaptureReceiptAcceptanceV2(string SchemaVersion, string State, Guid EventId,
    Guid ApplicationReceiptId, Guid CloudAcceptanceId, string AuthenticatedEvidenceSha256, string CloudAcceptedAtUtc);
