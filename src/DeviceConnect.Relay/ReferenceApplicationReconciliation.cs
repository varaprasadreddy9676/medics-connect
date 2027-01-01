using System.Globalization;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Core;
using DeviceConnect.Relay.Receipts;

namespace DeviceConnect.Relay;

internal sealed class ReferenceApplicationReconciliation(ReferenceRestTarget target, ReferenceCloudRelay cloud,
    ReferenceApplicationVerifier verifier) : IReferenceApplicationReconciliation
{
    public async Task<byte[]?> ReadExactEvidenceAsync(RelayDurableHandoffV2 handoff, CancellationToken ct)
    {
        var evidence = await target.ReadApplicationEvidenceAsync(handoff.EventId, ct);
        if (evidence is null)
            return null;
        if (verifier.VerifyExact(handoff.Binding, evidence) is not { } proof ||
            proof.HandoffId != handoff.HandoffId || proof.EventId != handoff.EventId || proof.ResultId != handoff.ResultId ||
            proof.Revision != handoff.Revision || proof.RepresentationSha256 != handoff.RepresentationSha256)
            throw new InvalidDataException("The target proof did not match the cloud handoff.");
        return evidence;
    }

    public async Task<RelayCloudApplicationAcceptanceV2> ReportExactEvidenceAsync(RelayApplicationNotice notice,
        CancellationToken ct)
    {
        var accepted = await cloud.PostApplicationEvidenceAsync(notice, ct);
        return new RelayCloudApplicationAcceptanceV2("2.0", notice.Evidence.Binding, accepted.EventId,
            accepted.ApplicationReceiptId, accepted.CloudAcceptanceId, accepted.AuthenticatedEvidenceSha256,
            accepted.CloudAcceptedAtUtc);
    }
}

internal sealed class ReferenceApplicationVerifier(string? pinnedSigner, string relayClientPublicKeySha256,
    TimeProvider clock, Func<Guid, RelayDurableHandoffV2?> readHandoff) : IRelayApplicationEvidenceVerifier
{
    internal RelayTargetReceiptV2? VerifyExact(RelayRouteBinding binding, ReadOnlySpan<byte> exactEvidence)
    {
        if (pinnedSigner is null || RelayTargetReceiptSubmissionV2.Decode(exactEvidence) is not { } wrapper)
            return null;
        var valid = RelayTargetProof.Verify(wrapper, pinnedSigner, relayClientPublicKeySha256, clock.GetUtcNow());
        return valid is not null && valid.TenantId == binding.TenantId && valid.FacilityId == binding.FacilityId &&
            valid.RelayId == binding.RelayId && valid.RouteId == binding.RouteId && valid.DestinationId == binding.DestinationId &&
            valid.GrantEpoch == binding.Version.ToString(CultureInfo.InvariantCulture) ? valid : null;
    }

    public RelayApplicationEvidenceV2? Verify(RelayRouteBinding binding, ReadOnlyMemory<byte> exactEvidence)
    {
        var proof = VerifyExact(binding, exactEvidence.Span);
        if (proof is null || readHandoff(proof.EventId) is not { } handoff || handoff.Binding != binding ||
            handoff.HandoffId != proof.HandoffId || handoff.ResultId != proof.ResultId || handoff.Revision != proof.Revision ||
            handoff.RepresentationSha256 != proof.RepresentationSha256)
            return null;
        return new RelayApplicationEvidenceV2(proof.SchemaVersion, binding, proof.EventId, proof.ResultId, proof.Revision,
            proof.AttemptId, proof.IdempotencyKey, proof.ApplicationReceiptId, proof.Outcome, proof.ExternalCommitRef,
            proof.ObservedAtUtc, proof.RepresentationSha256);
    }
}
