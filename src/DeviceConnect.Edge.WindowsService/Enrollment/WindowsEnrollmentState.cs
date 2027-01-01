using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.WindowsService.Enrollment;

internal sealed record EnrollmentAttempt(string SchemaVersion, string PolicySha256, string GrantId,
    string CodeSha256, string NonceSha256, string GrantExpiresAtUtc, string CsrDerBase64, string ProofBase64,
    EnrollmentCertificateV2? Certificate, string? HoldReason,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? CredentialScopeSha256 = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] EnrollmentCertificateV2? PreviousCertificate = null)
{
    internal bool IsValid() =>
        SchemaVersion == "2.0" && WireJson.IsDigest(PolicySha256) && WireJson.IsId(GrantId) &&
        (CredentialScopeSha256 is null || WireJson.IsDigest(CredentialScopeSha256)) &&
        (PreviousCertificate is null || CredentialScopeSha256 is not null &&
            WireJson.IsId(PreviousCertificate.GrantId) && PreviousCertificate.GrantId != GrantId &&
            WireJson.IsDigest(PreviousCertificate.CertificateSha256)) &&
        WireJson.IsDigest(CodeSha256) && WireJson.IsDigest(NonceSha256) && WireJson.IsUtc(GrantExpiresAtUtc) &&
        (HoldReason is null || Certificate is null && HoldReason is ("ENROLLMENT_CLOUD_CONFLICT" or
            "ENROLLMENT_CLOUD_REFUSED" or "ENROLLMENT_RESPONSE_REFUSED" or "ENROLLMENT_CERTIFICATE_REFUSED")) &&
        EnrollmentV2.TryBase64(CsrDerBase64, EnrollmentV2.MaxCsrBytes, out _) &&
        EnrollmentV2.TryBase64(ProofBase64, EnrollmentV2.MaxProofBytes, out _);
}

internal sealed class WindowsEnrollmentState(string path, Action<string> verify)
{
    private const int StateLimit = 65_536;

    internal FileStream Lock()
    {
        var lockPath = path + ".lock";
        verify(lockPath);
        var access = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            verify(lockPath);
            return access;
        }
        catch
        {
            access.Dispose();
            throw;
        }
    }

    internal EnrollmentAttempt? Read()
    {
        verify(path);
        if (!File.Exists(path))
            return null;
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (input.Length is < 1 or > StateLimit)
            throw new InvalidDataException("Enrollment state exceeds its bounds.");
        var encrypted = new byte[(int)input.Length];
        input.ReadExactly(encrypted);
        var clear = ProtectedData.Unprotect(encrypted, optionalEntropy: null, DataProtectionScope.CurrentUser);
        try
        {
            var attempt = JsonSerializer.Deserialize<EnrollmentAttempt>(clear, WireJson.Options);
            return attempt is { } && attempt.IsValid() ? attempt : throw new InvalidDataException("Enrollment state is invalid.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }
    }

    internal void Write(EnrollmentAttempt attempt)
    {
        verify(path);
        if (!attempt.IsValid())
            throw new InvalidDataException("Enrollment state is invalid.");
        var clear = JsonSerializer.SerializeToUtf8Bytes(attempt, WireJson.Options);
        byte[] encrypted;
        try
        {
            encrypted = ProtectedData.Protect(clear, optionalEntropy: null, DataProtectionScope.CurrentUser);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }
        if (encrypted.Length > StateLimit)
            throw new InvalidDataException("Enrollment state exceeds its bounds.");
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                output.Write(encrypted);
                output.Flush(flushToDisk: true);
            }
            verify(temporary);
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
