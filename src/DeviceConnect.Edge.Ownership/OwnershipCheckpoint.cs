using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.Ownership;

public sealed record OwnershipCheckpoint(long Revision, string StateSha256)
{
    public static OwnershipCheckpoint Empty { get; } = new(0, WireJson.Sha256([]));

    public bool IsValid() => Revision >= 0 && WireJson.IsDigest(StateSha256) &&
        (Revision > 0 || Equals(Empty));
}

public sealed record OwnershipAnchorState(OwnershipCheckpoint Committed, OwnershipCheckpoint? Pending)
{
    public static OwnershipAnchorState Empty { get; } = new(OwnershipCheckpoint.Empty, null);

    public bool IsValid() => Committed is { } && Committed.IsValid() &&
        (Pending is null || Pending.IsValid() && Committed.Revision < long.MaxValue &&
            Pending.Revision == Committed.Revision + 1);
}

public interface IOwnershipCheckpointAnchor
{
    OwnershipAnchorState Read();
    void CompareExchange(OwnershipAnchorState expected, OwnershipAnchorState next);
}

/// <summary>
/// Reference filesystem anchor. The host must protect its location and key independently of ledger snapshots.
/// </summary>
public sealed class AuthenticatedFileOwnershipAnchor : IOwnershipCheckpointAnchor, IDisposable
{
    private readonly string path;
    private readonly string directory;
    private readonly string lockFingerprint;
    private readonly Guid streamId;
    private readonly byte[] key;
    private bool disposed;

    public AuthenticatedFileOwnershipAnchor(string protectedPath, Guid streamId, ReadOnlySpan<byte> authenticationKey)
    {
        if (!Path.IsPathFullyQualified(protectedPath) || streamId == Guid.Empty || authenticationKey.Length != 32)
            throw new ArgumentException("The protected ownership anchor requires an absolute path, stream ID and 256-bit key.");

        path = Path.GetFullPath(protectedPath);
        directory = Path.GetDirectoryName(path)!;
        lockFingerprint = WireJson.Sha256(Encoding.UTF8.GetBytes(path));
        this.streamId = streamId;
        key = authenticationKey.ToArray();
    }

    public void ProvisionNew()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        using var guard = ProcessHeldDeviceLock.Acquire(directory, lockFingerprint);
        if (File.Exists(path) || new FileInfo(path).LinkTarget is not null)
            throw new OwnershipRefusedException("ANCHOR_ALREADY_PROVISIONED");

        Write(OwnershipAnchorState.Empty, replace: false);
    }

    public OwnershipAnchorState Read()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        using var guard = ProcessHeldDeviceLock.Acquire(directory, lockFingerprint);
        return ReadCore();
    }

    public void CompareExchange(OwnershipAnchorState expected, OwnershipAnchorState next)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        using var guard = ProcessHeldDeviceLock.Acquire(directory, lockFingerprint);
        var current = ReadCore();
        if (!current.Equals(expected) || !ValidTransition(current, next))
            throw new OwnershipRefusedException("ANCHOR_STATE_CHANGED");

        Write(next, replace: true);
    }

    public void Dispose()
    {
        disposed = true;
        CryptographicOperations.ZeroMemory(key);
    }

    private OwnershipAnchorState ReadCore()
    {
        try
        {
            var file = new FileInfo(path);
            if (!file.Exists || file.LinkTarget is not null || file.Length is < 32 or > 4096)
                throw new OwnershipRefusedException("ANCHOR_MISSING_OR_UNSAFE");

            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var bytes = new byte[(int)file.Length];
            input.ReadExactly(bytes);
            if (input.ReadByte() != -1)
                throw new OwnershipRefusedException("ANCHOR_INVALID");

            var envelope = JsonSerializer.Deserialize<AuthenticatedAnchor>(bytes, WireJson.Options);
            if (envelope is not { StreamId: var owner, State: { } state, Mac: { } mac } || owner != streamId ||
                !state.IsValid() || !WireJson.IsDigest(mac) ||
                !CryptographicOperations.FixedTimeEquals(ComputeMac(state), Convert.FromHexString(mac)))
                throw new OwnershipRefusedException("ANCHOR_INVALID");

            return state;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
        {
            throw new OwnershipRefusedException("ANCHOR_UNAVAILABLE");
        }
    }

    private void Write(OwnershipAnchorState state, bool replace)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(
            new AuthenticatedAnchor(streamId, state, Convert.ToHexStringLower(ComputeMac(state))), WireJson.Options);
        var temporary = Path.Combine(directory, ".anchor-" + Guid.NewGuid().ToString("N"));
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

            using (var output = new FileStream(temporary, options))
            {
                output.Write(bytes);
                output.Flush(flushToDisk: true);
            }

            File.Move(temporary, path, overwrite: replace);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    private byte[] ComputeMac(OwnershipAnchorState state) =>
        HMACSHA256.HashData(key, JsonSerializer.SerializeToUtf8Bytes(new AnchorAuthentication(streamId, state),
            WireJson.Options));

    private static bool ValidTransition(OwnershipAnchorState current, OwnershipAnchorState next) =>
        next.IsValid() && (current.Pending is { } pending
            ? next.Pending is null && (next.Committed == pending || next.Committed == current.Committed)
            : next.Pending is not null && next.Committed == current.Committed);

    private sealed record AnchorAuthentication(Guid StreamId, OwnershipAnchorState State);
    private sealed record AuthenticatedAnchor(Guid StreamId, OwnershipAnchorState State, string Mac);
}
