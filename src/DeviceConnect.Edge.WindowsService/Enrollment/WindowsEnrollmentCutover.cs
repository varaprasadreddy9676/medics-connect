using System.Security.Cryptography;
using DeviceConnect.Edge.Capture;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.Ownership;

namespace DeviceConnect.Edge.WindowsService.Enrollment;

internal static class WindowsEnrollmentCutover
{
    internal static async Task VerifyAsync(Assignment current, Assignment replacement, WindowsEnrollmentService enrollment,
        CancellationToken cancellationToken)
    {
        if (enrollment.ApprovedRotation(replacement) is not { } rotation || !Matches(current, replacement, rotation))
            throw new InvalidDataException("The replacement assignment does not match the approved renewal.");
        if (HasJournalWork(current))
            throw new InvalidDataException("The previous assignment still has unresolved acquisition evidence.");
        if (WindowsOwnershipBinding.IsRequired)
        {
            using var certificate = enrollment.OpenForApprovedAssignment(replacement)
                ?? throw new InvalidDataException("The replacement credential is unavailable.");
            using var binding = WindowsOwnershipBinding.Load(replacement, rotation, requireExistingCheckpoint: true);
            using var handler = WindowsGatewayTls.CreateHandler(replacement, certificate, useProxy: false);
            using var http = new HttpClient(handler, disposeHandler: false);
            await binding.VerifyReplacementAsync(replacement, http, cancellationToken);
        }
    }

    internal static bool Matches(Assignment current, Assignment replacement, OwnershipCertificateRotation rotation) =>
        current.FacilityId is not null && replacement.FacilityId == current.FacilityId &&
        replacement.TenantId == current.TenantId && replacement.GatewayId == current.GatewayId &&
        replacement.AssignmentId == current.AssignmentId && replacement.DeviceId == current.DeviceId &&
        replacement.Generation > current.Generation && replacement.ProfileLockSha256 == current.ProfileLockSha256 &&
        replacement.CloudOrigin == current.CloudOrigin && replacement.CloudTlsServerSha256 == current.CloudTlsServerSha256 &&
        replacement.TcpPort == current.TcpPort && replacement.Serial == current.Serial && replacement.ReadyFile == current.ReadyFile &&
        replacement.CaptureSpool == current.CaptureSpool &&
        current.GatewayCertificateSha256 == rotation.PriorSha256 &&
        replacement.GatewayCertificateSha256 == rotation.CurrentSha256;

    private static bool HasJournalWork(Assignment current)
    {
        var path = InstallerStorage.DataDirectory;
        var lane = FormattableString.Invariant($"{current.AssignmentId:N}-{current.Generation}.sqlite");
        var passive = Path.Combine(path, "journal-" + lane);
        var capture = Path.Combine(path, "capture-v2-" + lane);
        return HasWork(passive, false) || HasWork(capture, true);

        bool HasWork(string journalPath, bool v2)
        {
            var keyPath = journalPath + ".dpapi";
            var related = new[] { journalPath, journalPath + "-wal", journalPath + "-shm", keyPath };
            foreach (var file in related)
                InstallerStorage.VerifyEvidence(file);
            if (!related.Any(File.Exists))
                return false;
            if (new FileInfo(journalPath) is not { Exists: true, Length: > 0 } || !File.Exists(keyPath))
                return true;

            var key = JournalKey.LoadOrCreate(keyPath, journalPath);
            try
            {
                if (v2)
                {
                    using var journal = new SyntheticCaptureJournal(journalPath, current.Lane, key);
                    return journal.HasUnsettledWork();
                }

                using var passiveJournal = new EdgeJournal(journalPath, current.Lane, key);
                return passiveJournal.GetStatus().PendingCount != 0;
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
    }
}
