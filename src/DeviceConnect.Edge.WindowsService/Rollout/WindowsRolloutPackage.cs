using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.Ownership;
using DeviceConnect.Rollout;

namespace DeviceConnect.Edge.WindowsService;

internal sealed record RolloutStageApproval(string SchemaVersion, RolloutHostAction Action,
    string EffectiveAssignmentSha256, long EffectiveGeneration);
internal sealed record RolloutStageMaterial(byte[] Archive, SignedOwnershipDocument Approval);

internal static class WindowsRolloutPackage
{
    internal const int MaxArchiveBytes = 114_688;
    // The profile bundle is data-only. Additional libraries and executable packages need a different adapter.
    internal static readonly string NoDependenciesSha256 = WireJson.Sha256("[]"u8);

    internal static RolloutStageApproval Verify(RolloutHostAction action, RolloutStageMaterial material,
        X509Certificate2 approvalSigner, X509Certificate2 assignmentSigner, Assignment current,
        string currentArchiveSha256, DateTimeOffset now)
    {
        var lockValue = action.ExactLock;
        var publisher = WireJson.Sha256(assignmentSigner.RawData);
        var approver = WireJson.Sha256(approvalSigner.RawData);
        if (action.Kind != RolloutActionKind.Stage || action.ActionId == Guid.Empty || action.OperationId == Guid.Empty ||
            action.ExpectedRevision < 1 || action.TrustEpoch < 1 || action.ExpectedSessionId != Guid.Empty ||
            !WireJson.IsDigest(action.TrustEvidenceSha256) ||
            !WireJson.IsDigest(currentArchiveSha256) || action.Scope is not { } scope || scope.FacilityId == Guid.Empty ||
            scope.TenantId != current.TenantId || scope.HostId != current.GatewayId ||
            scope.DeviceId != current.DeviceId || action.IssuedAtUtc.Offset != TimeSpan.Zero ||
            action.ExpiresAtUtc.Offset != TimeSpan.Zero || action.IssuedAtUtc > now || action.ExpiresAtUtc <= now ||
            action.ExpiresAtUtc - action.IssuedAtUtc > TimeSpan.FromMinutes(2) ||
            action.Generation <= current.Generation || approver == publisher ||
            lockValue is null || lockValue.Role != "profile" || lockValue.HostOs != "windows" ||
            lockValue.Architecture != "x64" || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            lockValue.PackageId != "dc.synthetic.tcp-profile" || !Version.TryParse(lockValue.PackageVersion, out var version) ||
            version.Build < 0 || version.Revision != -1 || version.ToString(3) != lockValue.PackageVersion ||
            lockValue.SdkMajor != 1 || lockValue.SdkMinor != 0 ||
            lockValue.PublisherCertificateSha256 != publisher || lockValue.DependencyLockSha256 != NoDependenciesSha256 ||
            action.LockSha256 != lockValue.ComputeSha256() ||
            material.Archive.Length is < 1 or > MaxArchiveBytes || WireJson.Sha256(material.Archive) != lockValue.ArchiveSha256)
            throw new InvalidDataException("The approved staged profile or rollout action does not match.");

        var authority = new OwnershipAuthority(OwnershipAuthorityRole.Assignment, approver,
            approvalSigner.NotAfter.ToUniversalTime(), Revoked: false);
        var approval = authority.Verify<RolloutStageApproval>(material.Approval, OwnershipAuthorityRole.Assignment, now);
        if (approval.SchemaVersion != "2.0" || approval.Action != action ||
            approval.EffectiveAssignmentSha256 != currentArchiveSha256 || approval.EffectiveGeneration != current.Generation)
            throw new InvalidDataException("The rollout approval does not cover this exact installed generation.");

        using var stream = new MemoryStream(material.Archive, writable: false);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
        if (archive.Entries.Count != 3)
            throw new InvalidDataException("A staged synthetic profile must contain exactly three assignment entries.");
        var assignment = Entry("assignment.json", 16_384);
        if (WireJson.Sha256(assignment) != lockValue.ManifestSha256)
            throw new InvalidDataException("The staged assignment manifest digest does not match.");
        var next = Assignment.Read(assignmentSigner.RawData, assignment, Entry("assignment.p7s", 16_384),
            Entry("profile-lock.json", 65_536));
        if (!next.SyntheticOnly || !current.SyntheticOnly || next.TcpPort is null || current.TcpPort is null ||
            (!next.CloudOrigin.IsLoopback && !next.HasPinnedSiteCloud) ||
            next.CloudOrigin != current.CloudOrigin || next.CloudTlsServerSha256 != current.CloudTlsServerSha256 ||
            next.TcpPort != current.TcpPort ||
            next.TenantId != current.TenantId || next.FacilityId != current.FacilityId || next.GatewayId != current.GatewayId || next.DeviceId != current.DeviceId ||
            next.GatewayCertificateSha256 != current.GatewayCertificateSha256 || next.AssignmentId != current.AssignmentId ||
            next.Generation != action.Generation || next.ProfileLockSha256 != lockValue.ProfileLockSha256)
            throw new InvalidDataException("The staged profile cannot change synthetic transport or gateway identity.");
        return approval;

        byte[] Entry(string name, int max)
        {
            var entries = archive.Entries.Where(entry => entry.FullName == name).ToArray();
            if (entries is not [var match] || match.Length < 1 || match.Length > max)
                throw new InvalidDataException("The staged profile entry is missing or outside its bound.");
            using var input = match.Open();
            var bytes = new byte[(int)match.Length];
            input.ReadExactly(bytes);
            if (input.ReadByte() != -1)
                throw new InvalidDataException("The staged profile entry has an invalid length.");
            return bytes;
        }
    }
}
