using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.LocalStatus;
using DeviceConnect.Edge.Ownership;
using DeviceConnect.Rollout;
using DeviceConnect.Workstation;

namespace DeviceConnect.Edge.WindowsService;

internal sealed record WindowsRolloutEvidence(Guid PriorSessionId, long PriorGeneration, string EffectiveAssignmentSha256,
    long PendingRecords, long PendingBytes, long AvailableSpoolBytes, string CloudState, DateTimeOffset SampledAtUtc,
    string StageSha256);
internal sealed record WindowsRolloutStageResult(string Code, RolloutHostObservation? LocalObservation = null,
    WindowsRolloutEvidence? Evidence = null);

// Intended for the existing service identity only. The local observation is not a signed coordinator host proof.
internal sealed class WindowsRolloutStage(WindowsEdgeWorker worker)
{
    internal WindowsRolloutStageResult ObserveAndStage(RolloutHostAction action)
    {
        if (action.Kind != RolloutActionKind.Stage)
            return new("CUTOVER_REQUIRES_AUTHENTICATED_DRAIN_AND_HEALTH");
        if (action.Scope is null || action.ActionId == Guid.Empty)
            return new("STAGE_ACTION_INVALID");
        if (!OperatingIdentity.TryGetServiceSid(out _))
            return new("WINDOWS_SERVICE_IDENTITY_REQUIRED");

        try
        {
            var now = DateTimeOffset.UtcNow;
            InstallerStorage.VerifyEvidence(LocalMaintenanceContract.EffectiveAssignment);
            var current = SyntheticProvisioningPackage.Read(LocalMaintenanceContract.EffectiveAssignment);
            var observation = Observe(worker.GetSnapshot(), action, current.Fingerprint, now);
            if (observation is null)
                return new("CURRENT_OWNERSHIP_OR_JOURNAL_UNVERIFIED");

            using var approval = ReadCertificate("rollout-approval-authority.cer");
            using var publisher = ReadCertificate("assignment-authority.cer");
            VerifyCurrentGrant(current.Assignment, action.Scope, now);
            var line = $"rollout-{action.ActionId:N}";
            var material = new RolloutStageMaterial(ReadConfiguration(line + ".zip", WindowsRolloutPackage.MaxArchiveBytes),
                new(ReadConfiguration(line + ".json", 16_384), ReadConfiguration(line + ".p7s", 32_768)));
            WindowsRolloutPackage.Verify(action, material, approval, publisher, current.Assignment, current.Fingerprint, now);

            var exact = JsonSerializer.SerializeToUtf8Bytes(material, WireJson.Options);
            var stagePath = Path.Combine(InstallerStorage.DataDirectory, line + ".stage.json");
            StoreExact(stagePath, exact);
            var observedAt = DateTimeOffset.UtcNow;
            var latest = Observe(worker.GetSnapshot(), action, current.Fingerprint, observedAt);
            if (latest is null || latest.CaptureSessionId != observation.CaptureSessionId || observedAt >= action.ExpiresAtUtc)
                return new("STAGED_BYTES_RETAINED_OWNER_CHANGED");
            var evidence = new WindowsRolloutEvidence(Guid.Parse(latest.CaptureSessionId), current.Assignment.Generation,
                current.Fingerprint, latest.PendingRecords, latest.PendingBytes, latest.AvailableSpoolBytes, latest.CloudState,
                DateTimeOffset.Parse(latest.SampledAtUtc, System.Globalization.CultureInfo.InvariantCulture),
                WireJson.Sha256(exact));
            var fact = new RolloutHostObservation(Guid.NewGuid(), action.Scope, action.OperationId, action.ActionId,
                action.ExpectedRevision, RolloutFact.StageVerified, action.LockSha256, action.Generation, Guid.Empty,
                action.TrustEpoch, WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(evidence, WireJson.Options)), observedAt);
            return new("STAGED_WAITING_FOR_HOST_ATTESTATION_AND_DRAIN", fact, evidence);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            CryptographicException or InvalidOperationException or ArgumentException or JsonException)
        {
            return new("STAGE_TRUST_OR_STORAGE_REFUSED");
        }
    }

    internal static StatusSnapshot? Observe(StatusSnapshot status, RolloutHostAction action, string effective, DateTimeOffset now)
    {
        if (!DateTimeOffset.TryParseExact(status.SampledAtUtc, "O", System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.None, out var sample) || sample > now || sample < now.AddSeconds(-5) ||
            !DateTimeOffset.TryParseExact(status.CaptureObservedAtUtc, "O", System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.None, out var ownerSample) || ownerSample > sample || ownerSample < sample.AddSeconds(-5) ||
            status.ConfigurationState != "BOUND" || status.AcquisitionState != "SESSION_OPEN" ||
            status.OwnershipState != "AUTHORIZED_SYNTHETIC" || status.EffectiveAssignmentFingerprint != effective ||
            !WireJson.IsId(status.CaptureSessionId) || Guid.Parse(status.CaptureSessionId) != action.PriorSessionId ||
            !status.HasPendingRecords || !status.HasPendingBytes || !status.HasAvailableSpoolBytes ||
            status.PendingRecords < 0 || status.PendingBytes < 0 || status.AvailableSpoolBytes < 0)
            return null;
        return status;
    }

    private static void VerifyCurrentGrant(Assignment current, RolloutScope scope, DateTimeOffset now)
    {
        using var signer = ReadCertificate("ownership-assignment-authority.cer");
        var trust = new OwnershipAuthority(OwnershipAuthorityRole.Assignment, WireJson.Sha256(signer.RawData),
            signer.NotAfter.ToUniversalTime(), Revoked: false);
        var grant = trust.Verify<OwnershipGrant>(new(ReadConfiguration("ownership-grant.json", 16_384),
            ReadConfiguration("ownership-grant.p7s", 32_768)), OwnershipAuthorityRole.Assignment, now);
        var expected = new OwnershipScope(scope.TenantId, scope.FacilityId, scope.HostId, scope.DeviceId,
            WindowsOwnershipBinding.TransportFingerprint(current), current.GatewayCertificateSha256);
        if (grant.SchemaVersion != "2.0" || !grant.SyntheticOnly || grant.Scope != expected ||
            grant.AssignmentId != current.AssignmentId || grant.Generation != current.Generation ||
            grant.ProfileLockSha256 != current.ProfileLockSha256 || grant.ActivatesAtUtc > now || grant.ExpiresAtUtc <= now)
            throw new InvalidDataException("The installed physical ownership grant does not match this rollout scope.");
    }

    private static X509Certificate2 ReadCertificate(string name) =>
        X509CertificateLoader.LoadCertificate(ReadConfiguration(name, 8192));

    private static byte[] ReadConfiguration(string name, int limit)
    {
        var path = Path.Combine(InstallerStorage.ConfigDirectory, name);
        InstallerStorage.VerifyConfiguration(path);
        using var input = File.OpenRead(path);
        if (input.Length < 1 || input.Length > limit)
            throw new InvalidDataException("A rollout input exceeds its configured bound.");
        var bytes = new byte[(int)input.Length];
        input.ReadExactly(bytes);
        return bytes;
    }

    private static void StoreExact(string destination, byte[] exact)
    {
        InstallerStorage.VerifyEvidence(destination);
        if (File.Exists(destination))
        {
            using var existing = File.OpenRead(destination);
            if (existing.Length != exact.Length)
                throw new InvalidDataException("The existing staged record differs.");
            var prior = new byte[exact.Length];
            existing.ReadExactly(prior);
            if (!CryptographicOperations.FixedTimeEquals(prior, exact))
                throw new InvalidDataException("The existing staged record differs.");
            return;
        }

        var temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                output.Write(exact);
                output.Flush(flushToDisk: true);
            }
            InstallerStorage.VerifyEvidence(temporary);
            File.Move(temporary, destination, overwrite: false);
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
