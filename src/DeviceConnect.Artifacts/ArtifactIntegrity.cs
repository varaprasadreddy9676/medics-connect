using System.Security.Cryptography;

namespace DeviceConnect.Artifacts;

internal static class ArtifactIntegrity
{
    public static async Task VerifyAsync(IArtifactObjectStore store, ArtifactObjectVersion version,
        string artifactSha256, string mediaType, CancellationToken cancellationToken)
    {
        using var opened = await store.OpenAsync(version, cancellationToken);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[64 * 1024];
        var prefix = new byte[8];
        var prefixLength = 0;
        long observedLength = 0;
        while (await opened.Contents.ReadAsync(buffer, cancellationToken) is > 0 and var read)
        {
            observedLength += read;
            if (observedLength > version.ByteLength)
            {
                throw new ArtifactObjectIntegrityException();
            }

            if (prefixLength < prefix.Length)
            {
                var copy = Math.Min(read, prefix.Length - prefixLength);
                buffer.AsSpan(0, copy).CopyTo(prefix.AsSpan(prefixLength));
                prefixLength += copy;
            }

            sha.AppendData(buffer.AsSpan(0, read));
        }

        if (observedLength != version.ByteLength ||
            Convert.ToHexStringLower(sha.GetHashAndReset()) != artifactSha256 ||
            !ValidSignature(mediaType, prefix.AsSpan(0, prefixLength)))
        {
            throw new ArtifactObjectIntegrityException();
        }
    }

    private static bool ValidSignature(string media, ReadOnlySpan<byte> start) => media switch
    {
        "application/pdf" => start.Length >= 8 && start.StartsWith("%PDF-"u8),
        "image/png" => start.StartsWith<byte>([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        "image/jpeg" => start.StartsWith<byte>([0xff, 0xd8, 0xff]),
        _ => true,
    };
}
