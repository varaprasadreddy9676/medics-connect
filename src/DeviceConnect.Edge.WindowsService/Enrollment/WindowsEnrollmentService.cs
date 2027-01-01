using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.Ownership;

namespace DeviceConnect.Edge.WindowsService.Enrollment;

internal enum EnrollmentStage { NotConfigured, Ready, RetrySameGrant, Held, CertificateReady }

internal sealed record EnrollmentProgress(EnrollmentStage Stage, string Reason,
    string? CertificateSha256 = null, string? ValidUntilUtc = null);

// The status pipe has readers as well as operators. Invoke RedeemAsync only through an
// independently authorized operation. The DTO carries no URI, authority, prior key, or path.
internal sealed class WindowsEnrollmentService
{
    private const int MaxReply = 16_384;
    private readonly WindowsEnrollmentState state = new(
        Path.Combine(InstallerStorage.DataDirectory, "enrollment-attempt.dpapi"), InstallerStorage.VerifyEvidence);

    internal EnrollmentProgress GetStatus()
    {
        try
        {
            using var trust = WindowsEnrollmentTrust.ReadInstalled();
            if (trust is null)
                return new(EnrollmentStage.NotConfigured, "APPROVED_TRUST_REQUIRED");
            using var locked = state.Lock();
            var attempt = state.Read();
            if (attempt is null)
                return new(EnrollmentStage.Ready, "OPERATOR_GRANT_REQUIRED");
            if (attempt.PolicySha256 != trust.Fingerprint)
            {
                using var prior = CanStartRenewal(trust, attempt) && attempt.Certificate is { } approved
                    ? OpenBoundCertificate(trust, approved, DateTimeOffset.UtcNow) : null;
                return prior is not null ? new(EnrollmentStage.Ready, "RENEWAL_GRANT_REQUIRED") :
                    new(EnrollmentStage.Held, "APPROVED_POLICY_CHANGED");
            }
            if (attempt.HoldReason is { } reason)
                return new(EnrollmentStage.Held, reason);
            if (attempt.Certificate is null)
                return TryParseExactUtc(attempt.GrantExpiresAtUtc, out var expiry) &&
                    expiry.AddMinutes(10) > DateTimeOffset.UtcNow
                    ? new(EnrollmentStage.RetrySameGrant, "ORIGINAL_GRANT_REQUIRED")
                    : new(EnrollmentStage.Held, "GRANT_RECONCILIATION_REQUIRED");
            return VerifyCompleted(trust, attempt);
        }
        catch (Exception error) when (IsProtectedStateError(error))
        {
            return new(EnrollmentStage.Held, "PROTECTED_ENROLLMENT_STATE_UNAVAILABLE");
        }
    }

    internal async Task<EnrollmentProgress> RedeemAsync(EnrollmentGrantV2 grant, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(22));
        try
        {
            return await RedeemCoreAsync(grant, timeout.Token);
        }
        catch (HttpRequestException error) when (error.HttpRequestError == HttpRequestError.SecureConnectionError)
        {
            return new(EnrollmentStage.Held, "ENROLLMENT_TLS_REPAIR_REQUIRED");
        }
        catch (HttpRequestException)
        {
            return new(EnrollmentStage.RetrySameGrant, "ENROLLMENT_CONNECTION_RETRY");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new(EnrollmentStage.RetrySameGrant, "ENROLLMENT_TIMEOUT_RETRY");
        }
        catch (CryptographicException)
        {
            return new(EnrollmentStage.Held, "ENROLLMENT_LOCAL_TRUST_OR_KEY_REPAIR_REQUIRED");
        }
        catch (Exception error) when (IsProtectedStateError(error))
        {
            return new(EnrollmentStage.Held, "PROTECTED_ENROLLMENT_STATE_UNAVAILABLE");
        }
    }

    private async Task<EnrollmentProgress> RedeemCoreAsync(EnrollmentGrantV2 grant, CancellationToken ct)
    {
        if (grant.SchemaVersion != "2.0" || !WireJson.IsId(grant.GrantId) ||
            !TryParseExactUtc(grant.ExpiresAtUtc, out var expiry) ||
            !TryHashToken(grant.Code, out var codeDigest) || !TryHashToken(grant.Nonce, out var nonceDigest))
            return new(EnrollmentStage.Ready, "ENROLLMENT_GRANT_INVALID");

        using var trust = WindowsEnrollmentTrust.ReadInstalled();
        if (trust is null)
            return new(EnrollmentStage.NotConfigured, "APPROVED_TRUST_REQUIRED");
        using var locked = state.Lock();
        var attempt = state.Read();
        var now = DateTimeOffset.UtcNow;
        var previous = attempt?.PreviousCertificate;
        if (attempt is not null && attempt.GrantId != grant.GrantId && CanStartRenewal(trust, attempt))
        {
            previous = attempt.Certificate;
            attempt = null;
        }
        if (attempt is not null && (attempt.PolicySha256 != trust.Fingerprint || attempt.GrantId != grant.GrantId ||
            attempt.CodeSha256 != codeDigest || attempt.NonceSha256 != nonceDigest || attempt.GrantExpiresAtUtc != grant.ExpiresAtUtc))
            return new(EnrollmentStage.Held, "EXACT_PENDING_GRANT_REQUIRED");
        if (attempt is { HoldReason: { } reason })
            return new(EnrollmentStage.Held, reason);
        if (attempt is { Certificate: not null })
            return VerifyCompleted(trust, attempt);
        // A pending request can reconcile a response lost around expiry. The server still checks its replay window.
        if (expiry <= now - (attempt is null ? TimeSpan.Zero : TimeSpan.FromMinutes(10)) || expiry > now.AddMinutes(15))
            return new(EnrollmentStage.Held, "GRANT_RECONCILIATION_REQUIRED");

        var priorFingerprint = trust.Policy.PriorCertificateSha256;
        using var prior = previous is not null
            ? previous.CertificateSha256 == priorFingerprint ? OpenBoundCertificate(trust, previous, now) : null
            : priorFingerprint is null ? null : FindPriorCertificate(priorFingerprint);
        if ((priorFingerprint is not null || previous is not null) && prior is null)
            return new(EnrollmentStage.Held, "APPROVED_PRIOR_CERTIFICATE_UNAVAILABLE");
        using var key = WindowsEnrollmentKey.Open(trust.Policy, grant.GrantId, create: attempt is null);
        if (attempt is null)
        {
            var (csr, proof) = WindowsEnrollmentKey.PrepareRequest(key, Guid.Parse(grant.GrantId), grant.Nonce);
            attempt = new("2.0", trust.Fingerprint, grant.GrantId, codeDigest, nonceDigest, grant.ExpiresAtUtc, csr, proof,
                null, null, trust.CredentialScopeSha256, previous);
            state.Write(attempt); // Persist this exact proof and CSR before any network request.
        }

        using var client = trust.OpenHttp(prior);
        using var request = new HttpRequestMessage(HttpMethod.Post, trust.RedeemUri)
        {
            Content = JsonContent.Create(new RedeemScopedEnrollmentV2("2.0", attempt.GrantId, grant.Code,
                attempt.CsrDerBase64, attempt.ProofBase64, new(trust.Policy.TenantId, trust.Policy.FacilityId,
                    trust.Policy.GatewayId)), options: WireJson.Options),
        };
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            return response.StatusCode switch
            {
                HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable or HttpStatusCode.RequestTimeout =>
                    new(EnrollmentStage.RetrySameGrant, "ENROLLMENT_CLOUD_RETRY"),
                HttpStatusCode.Conflict => RecordHold(attempt, "ENROLLMENT_CLOUD_CONFLICT"),
                HttpStatusCode.Forbidden => RecordHold(attempt, "ENROLLMENT_CLOUD_REFUSED"),
                _ => RecordHold(attempt, "ENROLLMENT_RESPONSE_REFUSED"),
            };
        }

        var issued = await ReadCertificateAsync(response, ct);
        if (!ValidateIssued(trust, attempt, issued, key, DateTimeOffset.UtcNow))
            return RecordHold(attempt, "ENROLLMENT_CERTIFICATE_REFUSED");
        state.Write(attempt with { Certificate = issued, HoldReason = null });
        return Ready(issued!);
    }

    private EnrollmentProgress RecordHold(EnrollmentAttempt attempt, string reason)
    {
        state.Write(attempt with { HoldReason = reason });
        return new(EnrollmentStage.Held, reason);
    }

    private EnrollmentProgress VerifyCompleted(WindowsEnrollmentTrust trust, EnrollmentAttempt attempt)
    {
        using var key = WindowsEnrollmentKey.Open(trust.Policy, attempt.GrantId, create: false);
        if (!ValidateIssued(trust, attempt, attempt.Certificate, key, DateTimeOffset.UtcNow))
            return new(EnrollmentStage.Held, "ENROLLMENT_CERTIFICATE_REPAIR_REQUIRED");
        if (attempt.CredentialScopeSha256 is null && attempt.PolicySha256 == trust.Fingerprint)
            state.Write(attempt with { CredentialScopeSha256 = trust.CredentialScopeSha256 });
        return Ready(attempt.Certificate!);
    }

    // An already verified signed assignment is still the authority for activating this credential.
    internal X509Certificate2? OpenForApprovedAssignment(Assignment assignment)
    {
        using var trust = WindowsEnrollmentTrust.ReadInstalled();
        if (trust is null)
            return null;
        // Activation reads one immutable file snapshot while the renewal request holds the writer lock.
        var attempt = state.Read();
        var now = DateTimeOffset.UtcNow;
        var issued = attempt is null ? null : SelectCredential(trust, assignment, attempt, now);
        return issued is null ? null : OpenBoundCertificate(trust, issued, now);
    }

    internal static bool CanStartRenewal(WindowsEnrollmentTrust trust, EnrollmentAttempt attempt) =>
        attempt is { HoldReason: null, Certificate: { } issued } &&
        attempt.PolicySha256 != trust.Fingerprint &&
        (attempt.CredentialScopeSha256 ?? attempt.PolicySha256) == trust.CredentialScopeSha256 &&
        trust.Policy.PriorCertificateSha256 == issued.CertificateSha256 &&
        issued.TenantId == trust.Policy.TenantId && issued.FacilityId == trust.Policy.FacilityId &&
        issued.GatewayId == trust.Policy.GatewayId;

    internal static EnrollmentCertificateV2? SelectCredential(WindowsEnrollmentTrust trust, Assignment assignment,
        EnrollmentAttempt attempt, DateTimeOffset now)
    {
        if (assignment.FacilityId is not { } facility || facility == Guid.Empty ||
            trust.Policy.TenantId != assignment.TenantId.ToString("D") ||
            trust.Policy.FacilityId != facility.ToString("D") || trust.Policy.GatewayId != assignment.GatewayId.ToString("D"))
            return null;

        if (attempt is { HoldReason: null, Certificate: { } issued } &&
            (attempt.PolicySha256 == trust.Fingerprint || CanStartRenewal(trust, attempt)) &&
            issued.CertificateSha256 == assignment.GatewayCertificateSha256)
            return issued;

        if (attempt.PolicySha256 != trust.Fingerprint || attempt.PreviousCertificate is not { } previous ||
            previous.CertificateSha256 != trust.Policy.PriorCertificateSha256 ||
            previous.CertificateSha256 != assignment.GatewayCertificateSha256)
            return null;

        var overlapIsActive = attempt.Certificate is null ||
            (TryParseExactUtc(attempt.Certificate.PriorOverlapUntilUtc, out var overlap) && now < overlap);
        return overlapIsActive ? previous : null;
    }

    internal OwnershipCertificateRotation? ApprovedRotation(Assignment assignment)
    {
        if (assignment.FacilityId is null)
            return null;
        using var trust = WindowsEnrollmentTrust.ReadInstalled();
        var attempt = state.Read();
        if (trust is null || attempt is not { Certificate: { } issued, PreviousCertificate: { } previous } ||
            attempt.PolicySha256 != trust.Fingerprint || previous.CertificateSha256 != trust.Policy.PriorCertificateSha256 ||
            previous.CertificateSha256 == issued.CertificateSha256 ||
            SelectCredential(trust, assignment, attempt, DateTimeOffset.UtcNow) != issued)
            return null;
        using var certificate = OpenBoundCertificate(trust, issued, DateTimeOffset.UtcNow);
        return certificate is null ? null : new(previous.CertificateSha256, issued.CertificateSha256);
    }

    private static X509Certificate2? OpenBoundCertificate(WindowsEnrollmentTrust trust, EnrollmentCertificateV2 issued,
        DateTimeOffset now)
    {
        if (issued.SchemaVersion != "2.0" || !WireJson.IsId(issued.GrantId) || issued.TenantId != trust.Policy.TenantId ||
            issued.FacilityId != trust.Policy.FacilityId || issued.GatewayId != trust.Policy.GatewayId ||
            !TryParseExactUtc(issued.ValidUntilUtc, out var expires) || expires <= now ||
            !EnrollmentV2.TryBase64(issued.CertificateDerBase64, 8192, out var der) ||
            WireJson.Sha256(der) != issued.CertificateSha256)
            return null;
        using var key = WindowsEnrollmentKey.Open(trust.Policy, issued.GrantId, create: false);
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        return !certificate.HasPrivateKey && expires.UtcDateTime == certificate.NotAfter.ToUniversalTime() &&
            trust.VerifyCertificate(certificate, key, now) ? certificate.CopyWithPrivateKey(key) : null;
    }

    private static EnrollmentProgress Ready(EnrollmentCertificateV2 issued) =>
        new(EnrollmentStage.CertificateReady, "SIGNED_ASSIGNMENT_ACTIVATION_REQUIRED", issued.CertificateSha256, issued.ValidUntilUtc);

    internal static bool ValidateIssued(WindowsEnrollmentTrust trust, EnrollmentAttempt attempt, EnrollmentCertificateV2? issued,
        RSA key, DateTimeOffset now)
    {
        var policy = trust.Policy;
        if (issued?.SchemaVersion != "2.0" || issued.GrantId != attempt.GrantId || issued.TenantId != policy.TenantId ||
            issued.FacilityId != policy.FacilityId || issued.GatewayId != policy.GatewayId ||
            !TryParseExactUtc(issued.ValidUntilUtc, out var expires) || expires <= now || expires > now.AddDays(30) ||
            !EnrollmentV2.TryBase64(issued.CertificateDerBase64, 8192, out var der) ||
            WireJson.Sha256(der) != issued.CertificateSha256 ||
            (policy.PriorCertificateSha256 is null ? issued.PriorOverlapUntilUtc is not null :
                !TryParseExactUtc(issued.PriorOverlapUntilUtc, out var overlap) || overlap > now.AddMinutes(15) || overlap > expires))
            return false;
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        return !certificate.HasPrivateKey && expires.UtcDateTime == certificate.NotAfter.ToUniversalTime() &&
            trust.VerifyCertificate(certificate, key, now);
    }

    private static async Task<EnrollmentCertificateV2?> ReadCertificateAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (!string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            response.Content.Headers.ContentLength > MaxReply)
            return null;
        await using var input = await response.Content.ReadAsStreamAsync(ct);
        var bytes = new byte[MaxReply + 1];
        var count = await input.ReadAtLeastAsync(bytes, bytes.Length, throwOnEndOfStream: false, ct);
        return count > MaxReply ? null : JsonSerializer.Deserialize<EnrollmentCertificateV2>(bytes.AsSpan(0, count), WireJson.Options);
    }

    private static bool TryParseExactUtc(string? value, out DateTimeOffset timestamp) =>
        DateTimeOffset.TryParseExact(value, WireJson.UtcFormat, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out timestamp);

    private static bool TryHashToken(string value, out string digest)
    {
        digest = "";
        if (!EnrollmentV2.TryToken(value, out var bytes))
            return false;
        try
        {
            digest = WireJson.Sha256(bytes);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static X509Certificate2? FindPriorCertificate(string fingerprint)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        X509Certificate2? selected = null;
        try
        {
            var now = DateTime.UtcNow;
            foreach (var candidate in store.Certificates)
            {
                var matches = selected is null && WireJson.Sha256(candidate.RawData) == fingerprint &&
                    candidate.HasPrivateKey && candidate.NotBefore.ToUniversalTime() <= now && candidate.NotAfter.ToUniversalTime() > now;
                if (matches)
                    selected = candidate;
                else
                    candidate.Dispose();
            }
            if (selected is not null)
            {
                using var rsa = selected.GetRSAPrivateKey();
                if (rsa is null)
                {
                    selected.Dispose();
                    selected = null;
                }
            }
            return selected;
        }
        catch
        {
            selected?.Dispose();
            throw;
        }
    }

    private static bool IsProtectedStateError(Exception error) =>
        error is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or CryptographicException;
}
