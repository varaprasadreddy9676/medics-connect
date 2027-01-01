namespace DeviceConnect.Domain;

public enum TechnicalPolicyMode { Manual, VerifiedContext, ExceptionReview, ArtifactOnly }
public enum SourceStatus { Unknown, Final, Preliminary, Corrected, Retracted, QualityControl, Nonpatient }
public enum EvidenceIntegrity { Unverified, Verified, Quarantined }
public enum EvidenceQuality { Clean, ReviewsRequired, BlocksEligibility }
public enum ArtifactScan { Absent, Pending, Clean, Failed }
public enum TechnicalDisposition { Held, ReviewRequired, Rejected, Eligible, ArtifactReferenceEligible }

public sealed record PolicyScope(Guid TenantId, Guid FacilityId, Guid DeviceId, string ProfileLockSha256,
    string MappingVersion, string ContextIssuer, Guid DestinationId);

public sealed record ApprovedTechnicalPolicy(Guid PolicyId, int Version, PolicyScope Scope, TechnicalPolicyMode Mode,
    DateTimeOffset EffectiveFrom, DateTimeOffset ExpiresAt, bool DestinationAcceptsArtifactReferences);

public sealed record ContextIdentity(Guid ContextId, Guid IssuanceId, int Version, string Issuer);
public sealed record CurrentContext(ContextIdentity Identity, bool IsActive);

public sealed record AcquisitionEvidence(Guid RawId, int DraftVersion, PolicyScope Scope, ContextIdentity? AcquiredContext,
    bool AcquisitionAuthorityVerified, EvidenceIntegrity Integrity, EvidenceQuality Quality, SourceStatus SourceStatus,
    ArtifactScan ScanStatus);

public sealed record TechnicalReview(Guid RawId, int DraftVersion, ContextIdentity Context, Guid VerifierId, bool Approved);
public sealed record EligibilityDecision(TechnicalDisposition Disposition, string Reason, Guid? PolicyId, int? PolicyVersion);

public static class TechnicalEligibility
{
    public static EligibilityDecision Evaluate(AcquisitionEvidence evidence, CurrentContext? current,
        ApprovedTechnicalPolicy? approved, TechnicalReview? review, DateTimeOffset now)
    {
        if (approved is null)
            return new(TechnicalDisposition.Held, "NO_APPROVED_POLICY", null, null);

        EligibilityDecision Decide(TechnicalDisposition state, string reason) =>
            new(state, reason, approved.PolicyId, approved.Version);
        EligibilityDecision Hold(string reason) => Decide(TechnicalDisposition.Held, reason);

        if (approved.PolicyId == Guid.Empty || approved.Version <= 0 || approved.Scope != evidence.Scope ||
            now < approved.EffectiveFrom || now >= approved.ExpiresAt)
            return Hold("POLICY_SCOPE_OR_VALIDITY_MISMATCH");

        if (evidence.RawId == Guid.Empty || evidence.DraftVersion <= 0 || !evidence.AcquisitionAuthorityVerified ||
            evidence.Integrity != EvidenceIntegrity.Verified)
            return Hold("ACQUISITION_NOT_VERIFIED");

        if (evidence.SourceStatus != SourceStatus.Final)
            return Hold("SOURCE_STATUS_NOT_ELIGIBLE");

        if (evidence.AcquiredContext is not { Version: > 0 } original || original.IssuanceId == Guid.Empty ||
            original.ContextId == Guid.Empty || original.Issuer != approved.Scope.ContextIssuer ||
            current is not { IsActive: true } || current.Identity != original)
            return Hold("ACQUISITION_CONTEXT_MISMATCH");

        if (evidence.Quality is not EvidenceQuality.Clean and not EvidenceQuality.ReviewsRequired)
            return Hold("BLOCKING_QUALITY");

        var reviewNeeded = approved.Mode == TechnicalPolicyMode.Manual || evidence.Quality == EvidenceQuality.ReviewsRequired;
        if (reviewNeeded)
        {
            if (review is null)
                return Decide(TechnicalDisposition.ReviewRequired, "TECHNICAL_REVIEW_REQUIRED");
            if (review.RawId != evidence.RawId || review.DraftVersion != evidence.DraftVersion ||
                review.Context != original || review.VerifierId == Guid.Empty)
                return Hold("TECHNICAL_REVIEW_MISMATCH");
            if (!review.Approved)
                return Decide(TechnicalDisposition.Rejected, "TECHNICALLY_REJECTED");
        }

        return approved.Mode switch
        {
            TechnicalPolicyMode.ArtifactOnly when !approved.DestinationAcceptsArtifactReferences => Hold("ARTIFACT_ROUTE_NOT_APPROVED"),
            TechnicalPolicyMode.ArtifactOnly when evidence.ScanStatus == ArtifactScan.Clean =>
                Decide(TechnicalDisposition.ArtifactReferenceEligible, "APPROVED_ARTIFACT_REFERENCE"),
            TechnicalPolicyMode.ArtifactOnly => Hold("ARTIFACT_NOT_CLEARED"),
            TechnicalPolicyMode.Manual or TechnicalPolicyMode.VerifiedContext or TechnicalPolicyMode.ExceptionReview =>
                Decide(TechnicalDisposition.Eligible, reviewNeeded ? "TECHNICALLY_APPROVED" : "VERIFIED_CONTEXT_POLICY"),
            _ => Hold("POLICY_MODE_UNSUPPORTED")
        };
    }
}
