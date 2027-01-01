using System.Globalization;

namespace DeviceConnect.Artifacts;

public sealed record ArtifactObjectVersion(string Key, string Version, long ByteLength);
public sealed record ArtifactObjectRead(Stream Contents, IDisposable Owner) : IDisposable
{
    public void Dispose() => Owner.Dispose();
}

public interface IArtifactObjectStore
{
    Task<ArtifactObjectVersion> StagePartAsync(
        string objectKey, byte[] exactBytes, string sha256, CancellationToken cancellationToken);
    Task<ArtifactObjectVersion> AssembleAsync(
        string objectKey, IReadOnlyList<ArtifactObjectVersion> parts, long byteLength, CancellationToken cancellationToken);
    Task<ArtifactObjectRead> OpenAsync(ArtifactObjectVersion version, CancellationToken cancellationToken);
    Task ProtectCandidateAsync(ArtifactObjectVersion verifiedVersion, CancellationToken cancellationToken);
    Task<bool> IsProtectedCandidateAsync(string exactFinalKey, CancellationToken cancellationToken);
    Task DeleteStageAsync(string exactKey, CancellationToken cancellationToken);
}

internal static class ArtifactObjectKeys
{
    public static string Part(UploadRow upload, int number, string partSha) =>
        $"stage/{Prefix(upload)}/{number.ToString(CultureInfo.InvariantCulture)}-{partSha}";

    public static string Final(UploadRow upload) => $"evidence/{Prefix(upload)}/{upload.Envelope.ArtifactSha256}";

    private static string Prefix(UploadRow upload) => FormattableString.Invariant(
        $"{upload.Scope.TenantId:N}/{upload.Scope.FacilityId:N}/{upload.Envelope.AssignmentId}/{upload.Envelope.Generation}/{upload.Envelope.RawId}/{upload.Id:N}/{upload.ObjectEpoch:N}");
}

public sealed class ArtifactObjectMissingException() : IOException("Artifact object version is unavailable.");
public sealed class ArtifactObjectIntegrityException() : IOException("Artifact object version failed verification.");
