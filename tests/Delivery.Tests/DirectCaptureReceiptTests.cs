using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using Xunit;

namespace DeviceConnect.Delivery.Tests;

public sealed class DirectCaptureReceiptTests
{
    private static readonly DateTimeOffset Now = new(2027, 1, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void SignedApplicationRejectionDoesNotClaimAnExternalCommit()
    {
        using var signer = CreateSigner();
        var rejection = Receipt() with
        {
            Type = DirectCaptureReceiptV2.ApplicationRejected,
            ExternalCommitId = null,
            RejectionCode = "TARGET_CONTEXT_INVALID",
        };

        var exactProof = DirectCaptureReceiptProof.Sign(rejection, signer);
        Assert.Equal(rejection, DirectCaptureReceiptProof.Verify(exactProof, signer, Now));
        using var body = Body(exactProof);
        Assert.False(body.RootElement.TryGetProperty("externalCommitId", out _));
        Assert.Equal("TARGET_CONTEXT_INVALID", body.RootElement.GetProperty("rejectionCode").GetString());
    }

    [Fact]
    public void ExistingCommitShapeRemainsValidAndHasNoRejectionReason()
    {
        using var signer = CreateSigner();
        var confirmation = Receipt();
        var exactProof = DirectCaptureReceiptProof.Sign(confirmation, signer);
        Assert.Equal(confirmation, DirectCaptureReceiptProof.Verify(exactProof, signer, Now));
        using var body = Body(exactProof);
        Assert.Equal(confirmation.ExternalCommitId!.Value, body.RootElement.GetProperty("externalCommitId").GetGuid());
        Assert.False(body.RootElement.TryGetProperty("rejectionCode", out _));
    }

    [Fact]
    public void RefusesMixedOutcomesAndFreeTextRejectionReasons()
    {
        using var signer = CreateSigner();
        var confirmation = Receipt();
        var rejected = confirmation with { Type = DirectCaptureReceiptV2.ApplicationRejected, ExternalCommitId = null };
        foreach (var invalid in new[]
        {
            confirmation with { RejectionCode = "TARGET_REJECTED" },
            confirmation with { ExternalCommitId = null },
            rejected,
            rejected with { RejectionCode = "raw upstream message" },
            rejected with { ExternalCommitId = Guid.NewGuid(), RejectionCode = "TARGET_REJECTED" },
        })
        {
            Assert.False(invalid.IsValid());
            Assert.Throws<CryptographicException>(() => DirectCaptureReceiptProof.Sign(invalid, signer));
        }
    }

    private static DirectCaptureReceiptV2 Receipt() =>
        new("2.0", DirectCaptureReceiptV2.ApplicationConfirmed, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1, new string('a', 64), Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), WireJson.Utc(Now));

    private static X509Certificate2 CreateSigner()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Synthetic application receipt signer", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        return request.CreateSelfSigned(Now.AddHours(-1), Now.AddHours(1));
    }

    private static JsonDocument Body(byte[] proof) =>
        JsonDocument.Parse(RelayTargetReceiptSubmissionV2.Decode(proof)!.DecodeParts()!.Value.Body);
}
