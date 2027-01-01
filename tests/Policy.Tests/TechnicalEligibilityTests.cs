using DeviceConnect.Domain;
using Xunit;

namespace DeviceConnect.Policy.Tests;

public sealed class TechnicalEligibilityTests
{
    private readonly DateTimeOffset now = DateTimeOffset.Parse("2027-01-01T00:00:00Z",
        System.Globalization.CultureInfo.InvariantCulture);
    private readonly Guid contextId = Guid.NewGuid();
    private readonly Guid issuanceId = Guid.NewGuid();
    private readonly PolicyScope scope = new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), new string('a', 64),
        "2.0.0", "urn:dc:demo:order", Guid.NewGuid());

    [Theory]
    [InlineData(SourceStatus.Preliminary)]
    [InlineData(SourceStatus.Corrected)]
    [InlineData(SourceStatus.Retracted)]
    [InlineData(SourceStatus.QualityControl)]
    [InlineData(SourceStatus.Nonpatient)]
    [InlineData(SourceStatus.Unknown)]
    public void UnsupportedSourceStatusNeverEntersTechnicalEligibility(SourceStatus status)
    {
        var evidence = Evidence() with { SourceStatus = status };
        var decision = TechnicalEligibility.Evaluate(evidence, Context(), Policy(TechnicalPolicyMode.VerifiedContext), null, now);
        Assert.Equal(TechnicalDisposition.Held, decision.Disposition);
        Assert.Equal("SOURCE_STATUS_NOT_ELIGIBLE", decision.Reason);
    }

    [Fact]
    public void ReissuedOrCancelledContextCannotReplaceTheCapturedIssuance()
    {
        var evidence = Evidence();
        var original = Context();
        var policy = Policy(TechnicalPolicyMode.VerifiedContext);
        Assert.Equal(TechnicalDisposition.Eligible, TechnicalEligibility.Evaluate(evidence, original, policy, null, now).Disposition);
        var reissued = original with { Identity = original.Identity with { IssuanceId = Guid.NewGuid() } };
        var updated = original with { Identity = original.Identity with { Version = original.Identity.Version + 1 } };
        foreach (var candidate in new[] { reissued, updated, original with { IsActive = false } })
        {
            var decision = TechnicalEligibility.Evaluate(evidence, candidate, policy, null, now);
            Assert.Equal("ACQUISITION_CONTEXT_MISMATCH", decision.Reason);
        }
    }

    [Fact]
    public void MissingPolicyAndInvalidScopeOrWindowFailClosed()
    {
        var evidence = Evidence();
        var policy = Policy(TechnicalPolicyMode.VerifiedContext);
        Assert.Equal("NO_APPROVED_POLICY", TechnicalEligibility.Evaluate(evidence, Context(), null, null, now).Reason);
        Assert.Equal("POLICY_SCOPE_OR_VALIDITY_MISMATCH",
            TechnicalEligibility.Evaluate(evidence with { Scope = scope with { FacilityId = Guid.NewGuid() } },
                Context(), policy, null, now).Reason);
        Assert.Equal("POLICY_SCOPE_OR_VALIDITY_MISMATCH",
            TechnicalEligibility.Evaluate(evidence, Context(), policy, null, policy.ExpiresAt).Reason);
    }

    [Fact]
    public void ManualApprovalRequiresTheExactDraftAndDoesNotOverrideBlockingIntegrity()
    {
        var evidence = Evidence();
        var policy = Policy(TechnicalPolicyMode.Manual);
        var review = Review(evidence);
        Assert.Equal(TechnicalDisposition.ReviewRequired,
            TechnicalEligibility.Evaluate(evidence, Context(), policy, null, now).Disposition);
        Assert.Equal("TECHNICAL_REVIEW_MISMATCH",
            TechnicalEligibility.Evaluate(evidence, Context(), policy, review with { DraftVersion = 2 }, now).Reason);
        Assert.Equal(TechnicalDisposition.Rejected,
            TechnicalEligibility.Evaluate(evidence, Context(), policy, review with { Approved = false }, now).Disposition);
        Assert.Equal("ACQUISITION_NOT_VERIFIED",
            TechnicalEligibility.Evaluate(evidence with { Integrity = EvidenceIntegrity.Quarantined },
                Context(), policy, review, now).Reason);
        Assert.Equal("TECHNICALLY_APPROVED",
            TechnicalEligibility.Evaluate(evidence, Context(), policy, review, now).Reason);
    }

    [Fact]
    public void ExceptionsAreExplicitAndArtifactsWaitForBothIdentityAndScan()
    {
        var clean = Evidence();
        var warning = clean with { Quality = EvidenceQuality.ReviewsRequired };
        var exception = Policy(TechnicalPolicyMode.ExceptionReview);
        Assert.Equal(TechnicalDisposition.Eligible,
            TechnicalEligibility.Evaluate(clean, Context(), exception, null, now).Disposition);
        Assert.Equal(TechnicalDisposition.ReviewRequired,
            TechnicalEligibility.Evaluate(warning, Context(), exception, null, now).Disposition);
        Assert.Equal(TechnicalDisposition.Eligible,
            TechnicalEligibility.Evaluate(warning, Context(), exception, Review(warning), now).Disposition);
        var artifact = Policy(TechnicalPolicyMode.ArtifactOnly);
        Assert.Equal("ARTIFACT_ROUTE_NOT_APPROVED",
            TechnicalEligibility.Evaluate(clean with { ScanStatus = ArtifactScan.Clean }, Context(),
                artifact with { DestinationAcceptsArtifactReferences = false }, null, now).Reason);
        Assert.Equal("ARTIFACT_NOT_CLEARED",
            TechnicalEligibility.Evaluate(clean with { ScanStatus = ArtifactScan.Pending }, Context(), artifact, null, now).Reason);
        Assert.Equal(TechnicalDisposition.ArtifactReferenceEligible,
            TechnicalEligibility.Evaluate(clean with { ScanStatus = ArtifactScan.Clean }, Context(), artifact, null, now).Disposition);
        Assert.Equal("ACQUISITION_CONTEXT_MISMATCH",
            TechnicalEligibility.Evaluate(clean with { ScanStatus = ArtifactScan.Clean, AcquiredContext = null },
                Context(), artifact, null, now).Reason);
    }

    private AcquisitionEvidence Evidence() => new(Guid.NewGuid(), 1, scope, Context().Identity, true,
        EvidenceIntegrity.Verified, EvidenceQuality.Clean, SourceStatus.Final, ArtifactScan.Absent);
    private CurrentContext Context() => new(new(contextId, issuanceId, 1, scope.ContextIssuer), true);
    private ApprovedTechnicalPolicy Policy(TechnicalPolicyMode mode) => new(Guid.NewGuid(), 1, scope, mode,
        now.AddMinutes(-1), now.AddMinutes(1), mode == TechnicalPolicyMode.ArtifactOnly);
    private TechnicalReview Review(AcquisitionEvidence evidence) =>
        new(evidence.RawId, evidence.DraftVersion, Context().Identity, Guid.NewGuid(), true);
}
