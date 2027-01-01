using System.Buffers.Text;
using System.Text;

namespace DeviceConnect.Contracts;

public static class EnrollmentV2
{
    public const int MaxCsrBytes = 4096;
    public const int MaxProofBytes = 512;

    public static bool TryToken(string? value, out byte[] bytes)
    {
        bytes = [];
        if (value is not { Length: 43 })
            return false;
        Span<char> padded = stackalloc char[44];
        for (var index = 0; index < value.Length; index++)
        {
            padded[index] = value[index] switch { '-' => '+', '_' => '/', var character => character };
        }
        padded[^1] = '=';
        Span<byte> parsed = stackalloc byte[32];
        if (!Convert.TryFromBase64Chars(padded, parsed, out var count) || count != parsed.Length ||
            !value.Equals(Base64Url.EncodeToString(parsed), StringComparison.Ordinal))
            return false;
        bytes = parsed.ToArray();
        return true;
    }

    public static bool TryBase64(string? value, int maxBytes, out byte[] bytes)
    {
        bytes = [];
        if (value is not { Length: > 0 } || value.Length > ((maxBytes + 2) / 3) * 4)
            return false;
        var decoded = new byte[maxBytes];
        if (!Convert.TryFromBase64String(value, decoded, out var count) || count < 1 ||
            !value.Equals(Convert.ToBase64String(decoded, 0, count), StringComparison.Ordinal))
            return false;
        bytes = decoded.AsSpan(0, count).ToArray();
        return true;
    }

    // Exact ASCII payload signed by the new CSR private key using RSA PKCS#1 SHA-256.
    public static byte[] ProofMessage(Guid grantId, string nonce, ReadOnlySpan<byte> csr) =>
        Encoding.ASCII.GetBytes(FormattableString.Invariant(
            $"dc.enrollment.proof.v2\n{grantId:D}\n{nonce}\n{WireJson.Sha256(csr)}\n"));
}

public sealed record IssueEnrollmentV2(string SchemaVersion, string TenantId, string FacilityId, string GatewayId,
    string Mode, string? PriorCertificateSha256)
{
    public bool IsValid() => SchemaVersion == "2.0" && WireJson.IsId(TenantId) && WireJson.IsId(FacilityId) &&
        WireJson.IsId(GatewayId) && (Mode == "ENROLL" && PriorCertificateSha256 is null ||
            Mode == "RENEW" && WireJson.IsDigest(PriorCertificateSha256));
}

public sealed record RedeemEnrollmentV2(string SchemaVersion, string GrantId, string Code,
    string CsrDerBase64, string ProofBase64);

public sealed record EnrollmentScopeV2(string TenantId, string FacilityId, string GatewayId)
{
    public bool IsValid() => WireJson.IsId(TenantId) && WireJson.IsId(FacilityId) && WireJson.IsId(GatewayId);
}

public sealed record RedeemScopedEnrollmentV2(string SchemaVersion, string GrantId, string Code,
    string CsrDerBase64, string ProofBase64, EnrollmentScopeV2 ExpectedScope)
{
    public RedeemEnrollmentV2 Unscoped() => new(SchemaVersion, GrantId, Code, CsrDerBase64, ProofBase64);
}

public sealed record RevokeEnrollmentV2(string SchemaVersion, string TenantId, string FacilityId, string GatewayId,
    string CertificateSha256)
{
    public bool IsValid() => SchemaVersion == "2.0" && WireJson.IsId(TenantId) && WireJson.IsId(FacilityId) &&
        WireJson.IsId(GatewayId) && WireJson.IsDigest(CertificateSha256);
}

public sealed record EnrollmentGrantV2(string SchemaVersion, string GrantId, string Code, string Nonce, string ExpiresAtUtc);

public sealed record EnrollmentCertificateV2(string SchemaVersion, string GrantId, string TenantId, string FacilityId,
    string GatewayId, string CertificateDerBase64, string CertificateSha256, string ValidUntilUtc, string? PriorOverlapUntilUtc);
