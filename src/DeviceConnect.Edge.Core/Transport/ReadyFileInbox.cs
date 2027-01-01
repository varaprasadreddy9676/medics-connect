using System.Security.Cryptography;
using System.Text.Json;
using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.Core.Transport;

public enum ReadyFileState
{
    NotReady,
    Rejected,
    Committed,
    ExactReplay,
    Conflict,
    StorageUnavailable,
}

public sealed record ReadyFileOutcome(ReadyFileState State, string? IssueCode = null);

public sealed record CompletedFileEvidence(Guid ArtifactId, long ByteLength, string Sha256, string MediaType, DateTimeOffset ObservedAtUtc);

public interface ICompletedFileSink
{
    ValueTask<ICompletedFileStaging> BeginAsync(CompletedFileEvidence evidence, CancellationToken cancellationToken);
}

public interface ICompletedFileStaging : IAsyncDisposable
{
    // The host owns a private, encrypted stage. Disposal without CommitAsync must yield no positive receipt.
    Stream WritableEvidence { get; }
    ValueTask<EvidenceCommitStatus> CommitAsync(CancellationToken cancellationToken);
}

public sealed class ReadyFileInbox
{
    public const int MaximumStructuredBytes = 65_536;
    private const string MarkerSuffix = ".dc-ready.json";
    private const int MaximumManifestBytes = 2048;
    private readonly string root;
    private readonly long maximumArtifactBytes;

    public ReadyFileInbox(string approvedCanonicalDeviceDirectory, long maximumArtifactBytes)
    {
        if (!Path.IsPathFullyQualified(approvedCanonicalDeviceDirectory) ||
            !Directory.Exists(approvedCanonicalDeviceDirectory) || maximumArtifactBytes is < 1 or > 1_073_741_824)
        {
            throw new ArgumentException("The reference file inbox requires one existing local directory and bounded quota.");
        }

        root = Path.GetFullPath(approvedCanonicalDeviceDirectory);
        this.maximumArtifactBytes = maximumArtifactBytes;
    }

    public IEnumerable<Guid> EnumerateReadyIds() => EnumerateCandidates().Where(id => id.HasValue).Select(id => id!.Value);

    internal IEnumerable<Guid?> EnumerateCandidates()
    {
        foreach (var path in Directory.EnumerateFileSystemEntries(root, "*", SearchOption.TopDirectoryOnly))
        {
            var name = Path.GetFileName(path);
            if (name.EndsWith(MarkerSuffix, StringComparison.Ordinal) &&
                Guid.TryParseExact(name[..^MarkerSuffix.Length], "D", out var id) &&
                id != Guid.Empty && name == MarkerName(id))
            {
                yield return id;
            }
            else
            {
                yield return null;
            }
        }
    }

    public Task<ReadyFileOutcome> ReceiveAsync(Guid id, ICompletedFileSink sink, CancellationToken cancellationToken) =>
        ReceiveAsync(id, sink, lineOnly: false, cancellationToken);

    internal Task<ReadyFileOutcome> ReceiveLineAsync(Guid id, ICompletedFileSink sink, CancellationToken cancellationToken) =>
        ReceiveAsync(id, sink, lineOnly: true, cancellationToken);

    private async Task<ReadyFileOutcome> ReceiveAsync(Guid id, ICompletedFileSink sink, bool lineOnly,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(sink);
        if (id == Guid.Empty)
        {
            throw new ArgumentException("A ready artifact requires a nonempty identity.", nameof(id));
        }

        ReadyFileManifest manifest;
        try
        {
            await using var marker = NoLinkFile.OpenRead(root, MarkerName(id));
            var bytes = new byte[MaximumManifestBytes + 1];
            var length = await marker.ReadAtLeastAsync(bytes, bytes.Length, throwOnEndOfStream: false, cancellationToken);
            if (length is < 1 or > MaximumManifestBytes ||
                JsonSerializer.Deserialize<ReadyFileManifest>(bytes.AsSpan(0, length), WireJson.Options) is not { } parsed ||
                parsed.SchemaVersion != "1.0" || parsed.ArtifactId != id.ToString("D") ||
                !WireJson.IsDigest(parsed.Sha256) || parsed.ByteLength is < 1 || parsed.ByteLength > maximumArtifactBytes)
            {
                return Rejected("FILE_MANIFEST_INVALID");
            }

            manifest = parsed;
        }
        catch (FileNotFoundException)
        {
            return new ReadyFileOutcome(ReadyFileState.NotReady);
        }
        catch (JsonException)
        {
            return Rejected("FILE_MANIFEST_INVALID");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return Rejected("FILE_MANIFEST_PATH_REFUSED");
        }

        var descriptor = TypeFor(manifest.Extension);
        if (descriptor is null || (descriptor.Structured && manifest.ByteLength > MaximumStructuredBytes) ||
            (lineOnly && descriptor.MediaType != "text/plain"))
        {
            return Rejected("FILE_TYPE_OR_SIZE_REFUSED");
        }

        FileStream stream;
        try
        {
            stream = NoLinkFile.OpenRead(root, $"{id:D}.{manifest.Extension}");
        }
        catch (FileNotFoundException)
        {
            return new ReadyFileOutcome(ReadyFileState.NotReady, "FILE_AWAITING_PAYLOAD");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return Rejected("FILE_PAYLOAD_PATH_REFUSED");
        }

        await using (stream)
        {
            if (stream.Length != manifest.ByteLength)
            {
                return Rejected("FILE_LENGTH_MISMATCH");
            }

            var evidence = new CompletedFileEvidence(id, manifest.ByteLength, manifest.Sha256, descriptor.MediaType, DateTimeOffset.UtcNow);
            return descriptor.Structured
                ? await StoreStructuredAsync(manifest, evidence, stream, sink, cancellationToken)
                : await StoreArtifactAsync(manifest, evidence, stream, sink, cancellationToken);
        }
    }

    private static async Task<ReadyFileOutcome> StoreStructuredAsync(
        ReadyFileManifest manifest, CompletedFileEvidence evidence, Stream input,
        ICompletedFileSink sink, CancellationToken cancellationToken)
    {
        var bytes = new byte[checked((int)manifest.ByteLength + 1)];
        try
        {
            var observed = await input.ReadAtLeastAsync(bytes, bytes.Length, throwOnEndOfStream: false, cancellationToken);
            if (observed != manifest.ByteLength || WireJson.Sha256(bytes.AsSpan(0, observed)) != manifest.Sha256)
            {
                return Rejected("FILE_DIGEST_OR_LENGTH_MISMATCH");
            }
        }
        catch (IOException)
        {
            return Rejected("FILE_READ_INTERRUPTED");
        }

        var content = bytes[..^1];
        if (!StructuredFileEvidence.IsSupported(evidence.MediaType, content))
        {
            return Rejected("FILE_FORMAT_INVALID");
        }

        try
        {
            await using var stage = await sink.BeginAsync(evidence, cancellationToken);
            await stage.WritableEvidence.WriteAsync(content, cancellationToken);
            return StorageOutcome(await stage.CommitAsync(cancellationToken));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return StorageUnavailable();
        }
    }

    private static async Task<ReadyFileOutcome> StoreArtifactAsync(
        ReadyFileManifest manifest, CompletedFileEvidence evidence, Stream input,
        ICompletedFileSink sink, CancellationToken cancellationToken)
    {
        var buffer = new byte[65_536];
        var openingLength = (int)Math.Min(16, manifest.ByteLength);
        try
        {
            if (await input.ReadAtLeastAsync(buffer.AsMemory(0, openingLength), openingLength,
                    throwOnEndOfStream: false, cancellationToken) != openingLength ||
                !MatchesArtifactSignature(evidence.MediaType, buffer.AsSpan(0, openingLength)))
            {
                return Rejected("FILE_ARTIFACT_SIGNATURE_INVALID");
            }
        }
        catch (IOException)
        {
            return Rejected("FILE_READ_INTERRUPTED");
        }

        try
        {
            await using var stage = await sink.BeginAsync(evidence, cancellationToken);
            using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            digest.AppendData(buffer.AsSpan(0, openingLength));
            await stage.WritableEvidence.WriteAsync(buffer.AsMemory(0, openingLength), cancellationToken);
            long observed = openingLength;
            while (await input.ReadAsync(buffer, cancellationToken) is > 0 and var count)
            {
                observed += count;
                if (observed > manifest.ByteLength)
                {
                    return Rejected("FILE_DIGEST_OR_LENGTH_MISMATCH");
                }

                digest.AppendData(buffer.AsSpan(0, count));
                await stage.WritableEvidence.WriteAsync(buffer.AsMemory(0, count), cancellationToken);
            }

            if (observed != manifest.ByteLength || Convert.ToHexStringLower(digest.GetHashAndReset()) != manifest.Sha256)
            {
                return Rejected("FILE_DIGEST_OR_LENGTH_MISMATCH");
            }

            return StorageOutcome(await stage.CommitAsync(cancellationToken));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return StorageUnavailable();
        }
    }

    private static string MarkerName(Guid id) => $"{id:D}{MarkerSuffix}";

    private static bool MatchesArtifactSignature(string mediaType, ReadOnlySpan<byte> header) => mediaType switch
    {
        "application/pdf" => header.Length >= 8 && header.StartsWith("%PDF-"u8),
        "image/png" => header.StartsWith<byte>([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
        "image/jpeg" => header.StartsWith<byte>([0xFF, 0xD8, 0xFF]),
        _ => false,
    };

    private static ReadyFileType? TypeFor(string extension) => extension switch
    {
        "txt" => new ReadyFileType("text/plain", true),
        "csv" => new ReadyFileType("text/csv", true),
        "xml" => new ReadyFileType("application/xml", true),
        "json" => new ReadyFileType("application/json", true),
        "pdf" => new ReadyFileType("application/pdf", false),
        "png" => new ReadyFileType("image/png", false),
        "jpg" or "jpeg" => new ReadyFileType("image/jpeg", false),
        _ => null,
    };

    private static ReadyFileOutcome Rejected(string reason) => new(ReadyFileState.Rejected, reason);
    private static ReadyFileOutcome StorageUnavailable() => new(ReadyFileState.StorageUnavailable, "FILE_STAGE_UNAVAILABLE");

    private static ReadyFileOutcome StorageOutcome(EvidenceCommitStatus outcome) => outcome switch
    {
        EvidenceCommitStatus.Committed => new ReadyFileOutcome(ReadyFileState.Committed),
        EvidenceCommitStatus.ExactReplay => new ReadyFileOutcome(ReadyFileState.ExactReplay),
        EvidenceCommitStatus.Refused => new ReadyFileOutcome(ReadyFileState.Conflict, "FILE_IDENTITY_CONFLICT"),
        _ => StorageUnavailable(),
    };

    private sealed record ReadyFileType(string MediaType, bool Structured);
    private sealed record ReadyFileManifest(string SchemaVersion, string ArtifactId, string Extension, long ByteLength, string Sha256);
}
